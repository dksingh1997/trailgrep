// pages/connections/model.js: the catalog's search and grouping, the steps of the setup
// flow, the request a draft becomes, profile prices and the small readers, all against
// what the server answered (tests/web/payloads/connections).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { WEB } from "./helpers.mjs";
import { apiError, nestedError, payload, settingsPayload } from "./payloads/connections/kit.mjs";

const m = await import(join(WEB, "pages", "connections", "model.js"));
const SOURCES = payload("sources").items;
const byId = (id) => SOURCES.find((s) => s.id === id);

test("the catalog groups every source by category and says how each connects", () => {
  const groups = m.groupSources(SOURCES);
  assert.deepEqual(groups.map((g) => g.id), ["cloud", "identity", "code", "endpoint", "network", "saas", "custom"]);
  assert.equal(groups.reduce((n, g) => n + g.items.length, 0), SOURCES.length);
  assert.deepEqual(m.sourceMethods(byId("aws:cloudtrail")), ["s3"]);
  assert.deepEqual(m.sourceMethods(byId("custom:json")), ["s3", "push", "stream"]);
  assert.equal(m.methodLabel("s3"), "Bucket");
  assert.equal(m.methodLabel("pull"), "API pull");
  assert.equal(m.methodLabel("push"), "HTTP push");
  assert.equal(m.methodLabel("stream"), "Stream");
  const pushOnly = m.groupSources(SOURCES, "push");
  assert.ok(pushOnly.every((g) => g.items.every((s) => m.sourceMethods(s).includes("push"))));
  assert.ok(pushOnly.reduce((n, g) => n + g.items.length, 0) < SOURCES.length);
});

test("search matches name, vendor, category and method; every word must match", () => {
  assert.ok(m.searchSources(SOURCES, "cloudtrail").some((s) => s.id === "aws:cloudtrail"));
  assert.ok(m.searchSources(SOURCES, "okta").every((s) => /okta/i.test(s.name + s.vendor + s.id)));
  assert.ok(m.searchSources(SOURCES, "identity").length >= 3);
  assert.deepEqual(m.searchSources(SOURCES, "okta zzz"), []);
  assert.equal(m.searchSources(SOURCES, "  ").length, SOURCES.length);
  assert.ok(m.searchSources(SOURCES, "api pull").every((s) => m.sourceMethods(s).includes("pull")));
});

test("connected sources carry their connections", () => {
  const connected = SOURCES.filter((s) => m.sourceConnections(s).length);
  assert.equal(connected.length, 3);
  assert.deepEqual(m.sourceConnections(byId("aws:cloudtrail")).map((c) => c.name), ["Production CloudTrail"]);
  assert.deepEqual(m.sourceConnections(byId("aws:vpcflow")), []);
});

test("a bucket has seven steps, a push source four, the other methods five, in order", () => {
  assert.deepEqual(m.stepsFor("s3").map((s) => s.id), ["choose", "access", "discover", "preview", "index", "backfill", "review"]);
  assert.deepEqual(m.stepsFor("pull").map((s) => s.id), ["choose", "access", "preview", "index", "review"]);
  assert.deepEqual(m.stepsFor("push").map((s) => s.id), ["choose", "access", "index", "review"]);
  assert.equal(m.stepsFor("push")[1].label, "How will you send it?");
  assert.equal(m.stepsFor("stream")[1].label, "Give access");
  assert.equal(m.nextStep("s3", "access"), "discover");
  assert.equal(m.previousStep("pull", "preview"), "access");
  assert.equal(m.nextStep("pull", "review"), null);
  assert.equal(m.previousStep("s3", "choose"), null);
});

test("a draft becomes the body the server reads", () => {
  const draft = m.newDraft(byId("aws:cloudtrail"));
  assert.equal(draft.method, "s3");
  assert.equal(draft.index, "aws-cloudtrail");
  Object.assign(draft.account, { bucket: " logs-example ", role_arn: "arn:aws:iam::111122223333:role/trailgrep-logs-example-a7ea", external_id: "0123456789abcdef0123456789abcdef", account_id: "111122223333" });
  draft.prefix = "AWSLogs/";
  assert.deepEqual(m.draftBody(draft), {
    source_type: "aws:cloudtrail",
    method: "s3",
    storage_account: { bucket: "logs-example", role_arn: "arn:aws:iam::111122223333:role/trailgrep-logs-example-a7ea", external_id: "0123456789abcdef0123456789abcdef" },
    prefix: "AWSLogs/",
    index: "aws-cloudtrail",
  });
  draft.name = " Production CloudTrail ";
  draft.backfill = true;
  const created = m.draftBody(draft, true);
  assert.equal(created.name, "Production CloudTrail");
  assert.equal(created.retention_days, 90);
  assert.equal(created.backfill, true);
  draft.backfill_since = "2026-12-01T00:00:00Z";
  assert.deepEqual(m.draftBody(draft, true).backfill, { since: "2026-12-01T00:00:00Z" }, "the server reads since and until, not start");
  draft.index_mode = "existing";
  assert.equal("retention_days" in m.draftBody(draft, true), false, "an existing index keeps its own retention");
  draft.account_mode = "existing";
  draft.storage_account_id = "sa_1";
  assert.equal(m.draftBody(draft).storage_account_id, "sa_1");
  assert.equal("storage_account" in m.draftBody(draft), false);
});

test("pull sends config, push sends pasted samples, and secrets never rest in the browser", () => {
  const okta = m.newDraft(byId("okta:system"));
  okta.config = { domain: "example.okta.com", api_token: "00secret", lookback_hours: "" };
  assert.deepEqual(m.draftBody(okta), { source_type: "okta:system", method: "pull", config: { domain: "example.okta.com", api_token: "00secret" }, index: "okta-system" });
  const kept = m.persistableDraft(okta, ["api_token"]);
  assert.deepEqual(kept.config, { domain: "example.okta.com", lookback_hours: "" });
  assert.equal(JSON.stringify(kept).includes("00secret"), false);

  const push = m.newDraft(byId("custom:json"), "push");
  push.samples = '{"msg":"a"}\nnot json\n\n{"broken"';
  assert.deepEqual(m.draftBody(push).samples, [{ msg: "a" }, "not json", '{"broken"']);
  assert.equal("backfill" in m.draftBody(Object.assign(push, { backfill: true }), true), false, "only a bucket can backfill");
});

test("a profile's price comes from the pricing setting by profile and retention tier", () => {
  const pricing = settingsPayload("setting_pricing").value;
  assert.equal(m.rateFor(pricing, "full", 90), 0.4);
  assert.equal(m.rateFor(pricing, "lean", 30), 0.18);
  assert.equal(m.rateFor(pricing, "compact", 365), 0.25);
  assert.equal(m.rateFor(pricing, "full", 730), null, "no rate for two years in this table");
  assert.equal(m.rateFor(null, "full", 90), null);
  assert.equal(m.currencyOf(pricing), "USD");
  assert.equal(m.retentionTier(30), "30d");
  assert.equal(m.retentionTier(31), "90d");
  assert.equal(m.retentionTier(365), "1y");
  assert.equal(m.retentionTier(730), "2y");
  assert.equal(m.retentionLabel(null), "Kept for ever");
  assert.equal(m.retentionLabel(365), "1 year");
  assert.deepEqual(m.PROFILES.map((p) => p.id), ["full", "lean", "compact", "slim"]);
  for (const p of m.PROFILES) assert.ok(p.label && p.gives_up && p.gives && p.size && p.use, p.id);
});

test("the slim profile is listed with what it keeps and what Trailgrep finishes", () => {
  const slim = m.profileInfo("slim");
  assert.equal(slim.id, "slim", "slim is a profile of its own, not shown as another");
  assert.equal(slim.label, "Slim");
  assert.equal(m.PROFILES.at(-1), slim, "the smallest profile is listed last");
  assert.ok(slim.size.includes("smallest index"));
  assert.ok(slim.gives.includes("normalized fields (ecs.*)") && slim.gives.includes("only those fields keep a value column"));
  assert.ok(slim.gives_up.includes("searches and group-bys on any other field are finished by Trailgrep"));
  // The table a workspace saved before slim existed has no rate for it.
  assert.equal(m.rateFor(settingsPayload("setting_pricing").value, "slim", 90), null);
  assert.equal(m.rateFor({ rates: [{ profile: "slim", retention: "90d", rate_per_gb: "0.11" }] }, "slim", 90), 0.11);
  assert.equal(m.profileInfo("nothing").id, "full", "an unknown profile still reads as the first");
});

test("an error's field is read flat, as the server sends it, or from details", () => {
  assert.equal(m.errorField(apiError("error_test_role_arn")), "role_arn");
  assert.equal(m.errorField(nestedError("error_test_role_arn")), "role_arn");
  assert.equal(m.errorField(apiError("error_not_found")), null);
  assert.equal(m.errorExtra(apiError("error_create_checks_failed"), "checks").length, 4);
  assert.equal(m.errorExtra(nestedError("error_create_checks_failed"), "checks").length, 4);
  assert.equal(m.fieldLeaf("storage_account.role_arn"), "role_arn");
  assert.equal(m.fieldLeaf("name"), "name");
});

test("health readers: status, hourly series, seconds and flattened fields", () => {
  assert.equal(m.connectionStatus(payload("connection_s3")), "healthy");
  assert.equal(m.connectionStatus(payload("connection_pull_failing")), "failing");
  assert.equal(m.connectionStatus(payload("pause")), "paused");
  assert.equal(m.connectionStatus(payload("connection_push_waiting")), "waiting");
  assert.equal(m.connectionStatus(null), "unknown");
  const health = payload("health_s3");
  const day = m.hourlySeries(health.hourly, 24);
  assert.equal(day.events.length, 24);
  assert.equal(day.events.reduce((n, p) => n + p[1], 0), health.events_24h);
  assert.equal(day.bytes.reduce((n, p) => n + p[1], 0), health.bytes_24h);
  assert.equal(m.hourlySeries(health.hourly).events.length, 168);
  assert.equal(m.formatSeconds(42), "42s");
  assert.equal(m.formatSeconds(3397), "56m");
  assert.equal(m.formatSeconds(7060), "1h 57m");
  assert.equal(m.formatSeconds(200000), "2d 7h");
  assert.equal(m.formatSeconds(null), "\u2013");
  const fields = m.flattenFields(payload("preview_s3").events[0].normalised);
  assert.ok(fields.some((f) => f.name === "source.ip" && f.value === "198.51.100.24"));
  assert.ok(fields.some((f) => f.name === "user.target.name" && f.value === "deploy-bot"));
});

test("a finished backfill says how many files had been read before it ran", async () => {
  // What a real server answered for a source of one new file (GET /v1/backfills): the
  // connection read the file as soon as it was connected, so the backfill read nothing
  // and the row said "0 files, 0 events" beside an index holding 94,287 events.
  const ui = await import(join(WEB, "pages", "connections", "ui.js"));
  const done = (progress) => ({ status: "done", progress });
  assert.equal(ui.alreadyRead(done({ objects_total: 1, objects_done: 0, objects_failed: 0, events: 0 })), 1);
  assert.equal(ui.alreadyRead(done({ objects_total: 55, objects_done: 54, objects_failed: 0, events: 2898 })), 1);
  assert.equal(ui.alreadyRead(done({ objects_total: 20, objects_done: 20, objects_failed: 0 })), 0);
  assert.equal(ui.alreadyRead(done({ objects_total: 20, objects_done: 17, objects_failed: 3 })), 0, "a failed file was not read before");
  assert.equal(ui.alreadyRead({ status: "running", progress: { objects_total: 20, objects_done: 3 } }), 0, "not while it runs");
  assert.equal(ui.alreadyRead(done({ objects_total: null, objects_done: 4 })), 0, "no total, no claim");
  assert.equal(ui.alreadyRead(done({})), 0);
  assert.equal(ui.alreadyRead(null), 0);
});
