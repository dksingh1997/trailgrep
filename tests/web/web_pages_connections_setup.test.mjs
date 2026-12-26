// pages/connections/setup.js and its steps: choose, give access, discover, preview, index
// and profile, backfill, review and create, for a bucket, an API pull and an HTTP push,
// over the answers the server gave (tests/web/payloads/connections).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems, fixture } from "./helpers.mjs";
import { ME, answers, apiError, buttonNamed, fieldNamed, nestedError, payload, rejects, resetPage, settingsPayload } from "./payloads/connections/kit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "connections", "setup.js"));

const BASE = {
  listSources: answers("sources"),
  listStorageAccounts: () => Promise.resolve({ items: [], next: null }),
  listIndexes: () => Promise.resolve({ items: [], next: null }),
  getSetting: () => Promise.resolve(settingsPayload("setting_pricing")),
};

async function open(api, query, me) {
  resetPage(document);
  const ctx = await makeCtx({ api: Object.assign({}, BASE, api), me: me || ME.admin, query: query || {}, path: "/connections/new" });
  const view = page.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(5);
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
  };
}

const S3 = { source: "aws:cloudtrail", method: "s3" };

test("without connections:write the flow is not offered", async () => {
  const t = await open({}, { source: "aws:cloudtrail" }, ME.analyst);
  assert.ok(textOf(t.el).includes("Your role cannot connect a source"));
  assert.ok(textOf(t.el).includes("connections:write"));
  assert.equal(t.calls("listSources").length, 0);
  assert.deepEqual(a11yProblems(document), []);
});

test("choose: search the sources, then see how the chosen one connects and what it needs", async () => {
  const t = await open({});
  assert.equal(t.step(), "choose");
  assert.equal(t.el.querySelectorAll("a[data-source]").length, payload("sources").items.length);
  t.fill("q", "cloudtrail");
  const found = t.el.querySelectorAll("a[data-source]");
  assert.ok(found.length >= 1 && found.length < 5);
  assert.equal(found[0].getAttribute("href"), "#/connections/new?source=aws%3Acloudtrail&step=choose");
  assert.equal(buttonNamed(t.el, "Continue"), null, "nothing to continue with before a source is chosen");
  assert.deepEqual(a11yProblems(document), []);

  // Following the link changes only the query string.
  t.view.update(Object.assign({}, t.ctx, { query: { source: "custom:json", step: "choose" } }));
  assert.ok(textOf(t.el).includes("Custom JSON logs"));
  const radios = t.el.querySelectorAll('input[name="method"]');
  assert.deepEqual(radios.map((r) => r.value), ["s3", "push", "stream"]);
  assert.equal(radios[0].checked, true);
  assert.ok(textOf(t.el).includes("s3:GetObject"), "says what the bucket role must allow");
  assert.equal(t.el.querySelectorAll(".stepper-item").length, 7, "the rail shows the bucket steps");
  radios[1].checked = true;
  fire(radios[1], "change");
  assert.equal(t.el.querySelectorAll(".stepper-item").length, 4, "the rail follows the method: a push source is done in four steps");
  assert.deepEqual(t.ctx.navigations.at(-1).patch, { method: "push" });
  assert.ok(t.el.querySelector('[role="progressbar"]').getAttribute("aria-label").startsWith("Step 1 of 4"));
  assert.deepEqual(a11yProblems(document), []);
  await t.click("Continue");
  assert.equal(t.step(), "access");
  assert.deepEqual(t.ctx.navigations.at(-1), { kind: "setQuery", patch: { step: "access", method: "push" }, push: true });
});

test("bucket access: the role to create, with a copyable command and a launch link", async () => {
  const t = await open({ linkStorageAccount: answers("link") }, Object.assign({ step: "access" }, S3));
  assert.equal(t.step(), "access");
  t.fill("bucket", "logs-example");
  t.fill("account_id", "111122223333");
  t.fill("prefix", "AWSLogs/");
  await t.click("Show the role to create");
  assert.deepEqual(t.calls("linkStorageAccount")[0].args[0], { bucket: "logs-example", prefix: "AWSLogs/", region: undefined, account_id: "111122223333", external_id: undefined });
  const role = t.el.querySelector(".conn-role");
  const link = payload("link");
  assert.ok(textOf(role).includes(link.role_name));
  assert.ok(textOf(role).includes(link.external_id));
  assert.ok(textOf(role).includes("s3:ListBucket"), "the policy is spelled out");
  assert.ok(textOf(role).includes("aws cloudformation deploy"));
  assert.ok(buttonNamed(role, "Copy AWS CLI commands"), "the command can be copied");
  assert.equal(buttonNamed(role, "Open the template in the AWS console").getAttribute("href"), link.cloudformation.url);
  assert.equal(t.field("role_arn").value, link.role_arn, "the ARN the stack will make is filled in");
  assert.equal(t.field("region").value, "us-east-1");
  assert.deepEqual(a11yProblems(document), []);
});

test("bucket access: a deployment without a template link still gives the commands; a bad bucket name is said under the field", async () => {
  const t = await open({ linkStorageAccount: answers("link_missing_settings") }, Object.assign({ step: "access" }, S3));
  t.fill("bucket", "logs-example");
  await t.click("Show the role to create");
  const role = t.el.querySelector(".conn-role");
  assert.ok(textOf(role).includes("TRAILGREP_SERVICE_ROLE_ARN is not set on the server"));
  assert.equal(buttonNamed(role, "Open the template in the AWS console"), null);
  assert.ok(textOf(role).includes("aws cloudformation deploy"));
  assert.deepEqual(a11yProblems(document), []);

  const bad = await open({ linkStorageAccount: rejects("error_link_bucket") }, Object.assign({ step: "access" }, S3));
  bad.fill("bucket", "s3://logs-example");
  await bad.click("Show the role to create");
  assert.ok(bad.errorOf("bucket").includes("not an ARN and not an s3:// URL"));
  assert.equal(bad.field("bucket").value, "s3://logs-example", "the input is kept");
  assert.equal(bad.field("bucket").getAttribute("aria-invalid"), "true");
  assert.deepEqual(a11yProblems(document), []);
});

test("test access: the exact failure and its fix, then a pass moves on", async () => {
  let answer = payload("test_s3_fail_assume_role");
  const t = await open({ testConnection: () => Promise.resolve(answer), discoverConnection: answers("discover") }, Object.assign({ step: "access" }, S3));
  t.fill("bucket", "logs-example");
  t.fill("role_arn", "arn:aws:iam::111122223333:role/trailgrep-logs-example-a7ea");
  await t.click("Test access");
  const sent = t.calls("testConnection")[0].args[0];
  assert.equal(sent.source_type, "aws:cloudtrail");
  assert.deepEqual(sent.storage_account, { bucket: "logs-example", role_arn: "arn:aws:iam::111122223333:role/trailgrep-logs-example-a7ea" });
  const failed = t.el.querySelector('li[data-check="assume_role"]');
  assert.ok(textOf(failed).includes("Failed"));
  assert.ok(textOf(failed).includes("AWS refused to let Trailgrep assume"));
  assert.ok(textOf(failed).includes("Fix: In the account that owns the bucket, open the role's trust policy"));
  assert.ok(textOf(t.el.querySelector('li[data-check="list_prefix"]')).includes("Not checked"));
  assert.deepEqual(a11yProblems(document), []);
  await t.click("Continue");
  assert.equal(t.step(), "access", "Continue tests again and stays while a check fails");
  assert.equal(t.calls("testConnection").length, 2);

  answer = payload("test_s3_pass");
  await t.click("Test access");
  assert.ok(textOf(t.el).includes("Access works: every check passed."));
  assert.equal(t.el.querySelectorAll(".conn-check.is-pass").length, payload("test_s3_pass").checks.filter((c) => c.status === "pass").length);
  await t.click("Continue");
  assert.equal(t.step(), "discover");
  assert.equal(t.calls("testConnection").length, 3, "a passed test is not run twice");
});

test("test access: a field the server rejects is named under that field, flat or under details", async () => {
  for (const make of [apiError, nestedError]) {
    const t = await open({ testConnection: () => Promise.reject(make("error_test_role_arn")) }, Object.assign({ step: "access" }, S3));
    t.fill("bucket", "logs-example");
    t.fill("role_arn", "not-an-arn");
    await t.click("Test access");
    assert.ok(t.errorOf("role_arn").length > 10, "the message is under the role ARN field");
    assert.equal(t.field("role_arn").value, "not-an-arn");
    assert.deepEqual(a11yProblems(document), []);
  }
});

test("discover: what was found, with sample objects, and a prefix to use", async () => {
  const t = await open({ discoverConnection: answers("discover"), previewConnection: answers("preview_s3") }, Object.assign({ step: "discover" }, S3));
  const found = t.el.querySelectorAll("li[data-found]");
  assert.equal(found.length, 4);
  assert.equal(found[0].dataset.found, "aws:cloudtrail", "the chosen source comes first");
  assert.ok(textOf(found[0]).includes("AWSLogs/111122223333/CloudTrail/"));
  assert.ok(textOf(found[0]).includes("2 sample objects, for example AWSLogs/111122223333/CloudTrail/us-east-1/"));
  assert.ok(textOf(found[0]).includes("Recognised by file name"));
  assert.ok(textOf(found[3]).includes("A guess from the content"));
  assert.deepEqual(a11yProblems(document), []);
  await t.click("Use the prefix AWSLogs/111122223333/CloudTrail/");
  assert.equal(t.field("prefix").value, "AWSLogs/111122223333/CloudTrail/");
  assert.ok(textOf(t.el).includes("Using this prefix"));
  assert.equal(t.calls("discoverConnection").length, 1, "choosing a prefix does not look again");
  await t.click("Continue");
  assert.equal(t.step(), "preview");
  assert.equal(t.calls("previewConnection")[0].args[0].prefix, "AWSLogs/111122223333/CloudTrail/");
});

test("discover: when access broke meanwhile, the checks are shown with the way back", async () => {
  const t = await open({ discoverConnection: rejects("error_discover_checks_failed") }, Object.assign({ step: "discover" }, S3));
  assert.ok(textOf(t.el).includes("Could not look into the bucket"));
  const failed = t.el.querySelector('li[data-check="list_prefix"]');
  assert.ok(textOf(failed).includes("AWS refused to let Trailgrep assume"));
  assert.ok(textOf(failed).includes("Fix:"));
  assert.deepEqual(a11yProblems(document), []);
  await t.click("Back to Give access");
  assert.equal(t.step(), "access");
});

test("preview: raw line beside parsed event beside normalised fields, with the timestamp", async () => {
  const t = await open({ previewConnection: answers("preview_s3") }, Object.assign({ step: "preview" }, S3));
  const panes = t.el.querySelectorAll(".conn-pane");
  assert.deepEqual(panes.map((p) => p.getAttribute("aria-label")), ["Raw line", "Parsed event", "Normalised fields"]);
  const event = payload("preview_s3").events[0];
  assert.ok(textOf(panes[0]).includes("CreateAccessKey"));
  assert.ok(textOf(panes[1]).includes("eventName"));
  assert.ok(textOf(panes[2]).includes("source.ip"));
  assert.ok(textOf(panes[2]).includes("198.51.100.24"));
  assert.ok(textOf(t.el.querySelector(".conn-event-time")).includes(event.timestamp.value));
  assert.ok(textOf(t.el.querySelector(".conn-event-time")).includes(event.timestamp.explanation));
  assert.ok(textOf(t.el).includes("3 events parsed"));
  assert.ok(textOf(t.el).includes("Event 1 of 3"));
  await t.click("Next event");
  assert.ok(textOf(t.el).includes("Event 2 of 3"));
  assert.deepEqual(a11yProblems(document), []);
});

test("preview: warnings are shown; pasted samples preview a stream source; nothing yet is not a dead end", async () => {
  const t = await open({ previewConnection: answers("preview_samples") }, { source: "custom:json", method: "stream", step: "preview" });
  assert.ok(textOf(t.el).includes("from the samples you pasted"));
  await t.click("Next event");
  assert.ok(textOf(t.el.querySelector(".conn-event-time")).includes("it gets the time of the event before it"));
  assert.ok(textOf(t.el).includes("Not from the event"));
  assert.deepEqual(a11yProblems(document), []);

  const none = await open({ previewConnection: rejects("error_preview_nothing_yet") }, { source: "custom:json", method: "stream", step: "preview" });
  assert.ok(textOf(none.el).includes("Nothing has arrived for this push source yet"));
  none.fill("samples", '{"msg":"hello"}');
  await none.click("Preview again");
  assert.deepEqual(none.calls("previewConnection").at(-1).args[0].samples, [{ msg: "hello" }]);
  assert.ok(buttonNamed(none.el, "Continue"), "the flow can go on without a preview");

  const empty = await open({ previewConnection: answers("preview_s3_no_files") }, Object.assign({ step: "preview" }, S3));
  assert.ok(textOf(empty.el).includes("No file under this prefix matches this source type yet"));
  assert.ok(buttonNamed(empty.el, "Back to Discover"));
  assert.deepEqual(a11yProblems(document), []);
});

test("index and profile: what each profile costs per GB and gives up; the price follows retention", async () => {
  const t = await open({}, Object.assign({ step: "index" }, S3));
  assert.equal(t.field("index").value, "aws-cloudtrail");
  const cards = t.el.querySelectorAll("label[data-profile]");
  assert.deepEqual(cards.map((c) => c.dataset.profile), ["full", "lean", "compact", "slim"]);
  assert.ok(textOf(cards[0]).includes("$0.40 per GB ingested, kept 90 days"));
  assert.ok(textOf(cards[1]).includes("$0.24 per GB"));
  assert.ok(textOf(cards[2]).includes("$0.16 per GB"));
  assert.ok(textOf(cards[1]).includes("Gives up:"));
  // The workspace's own price table has no rate for slim: the card says so and gives no figure.
  const slim = textOf(cards[3]);
  assert.ok(slim.includes("Slim") && slim.includes("No price is set for 90 days"), slim);
  assert.ok(slim.includes("Size on disk: the smallest index, about 14% smaller than compact."));
  assert.ok(slim.includes("searches and group-bys on any other field are finished by Trailgrep"));
  assert.ok(textOf(cards[2]).includes("About 22% of the raw json".toLowerCase()) || textOf(cards[2]).toLowerCase().includes("about 22%"));
  const days = t.field("retention_days");
  days.value = "365";
  fire(days, "change");
  assert.ok(textOf(t.el.querySelector('label[data-profile="full"]')).includes("$0.60 per GB ingested, kept 1 year"));
  const lean = t.el.querySelector('label[data-profile="lean"] input');
  lean.checked = true;
  fire(lean, "change");
  assert.deepEqual(a11yProblems(document), []);
  t.fill("index", "");
  await t.click("Continue");
  assert.equal(t.step(), "index");
  assert.equal(t.errorOf("index"), "Give the index a name.");
});

test("index: an index that exists is offered with its own profile and retention; no price table is said plainly", async () => {
  const t = await open({ listIndexes: () => Promise.resolve(settingsPayload("indexes_after")) }, Object.assign({ step: "index" }, S3));
  const existing = settingsPayload("indexes_after").items.find((i) => i.name === "aws-cloudtrail");
  assert.equal(t.field("index").localName, "select", "the source's default index exists, so it is chosen");
  assert.ok(textOf(t.el).includes("Profile and retention belong to the index"));
  assert.ok(textOf(t.el).includes(existing.profile === "full" ? "Full" : "Lean"));
  await t.click("A new index");
  assert.equal(t.field("index").localName, "input");
  assert.deepEqual(a11yProblems(document), []);

  const unpriced = await open({ getSetting: () => Promise.reject(Object.assign(new Error("No such setting."), { status: 404, code: "not_found" })) }, Object.assign({ step: "index" }, S3));
  assert.ok(textOf(unpriced.el).includes("No price table is configured"));
  assert.ok(textOf(unpriced.el.querySelector('label[data-profile="lean"]')).includes("about 30% of the raw json"));
  assert.deepEqual(a11yProblems(document), []);
});

test("backfill: off by default; turning it on shows the estimate, and the server prices it", async () => {
  const quote = fixture("GET_v1_usage_quote.json");
  const t = await open({ estimateConnection: answers("estimate"), getUsageQuote: () => Promise.resolve(quote) }, Object.assign({ step: "backfill" }, S3));
  assert.equal(t.calls("estimateConnection").length, 0);
  assert.ok(textOf(t.el).includes("reads files that arrive from now on"));
  const box = t.field("backfill");
  box.checked = true;
  fire(box, "change");
  await tick(8);
  const estimate = payload("estimate");
  assert.ok(textOf(t.el).includes("Files to read"));
  assert.ok(textOf(t.el).includes(String(estimate.objects)));
  assert.ok(textOf(t.el).includes(estimate.estimated_duration));
  assert.ok(textOf(t.el).includes(estimate.assumptions[0]));
  // No price is worked out in the page: the GB a day of the estimate go to the server,
  // and what it answers is printed.
  assert.ok(!textOf(t.el).includes("One-time cost"));
  const asked = t.calls("getUsageQuote").map((c) => c.args[0]).filter((q) => q.gb_per_day !== "1");
  // The profile of the index goes with the question, for a workspace whose own price
  // table prices each profile. It is not a field of the form: the list price has one rate.
  assert.deepEqual(asked, [{ gb_per_day: "0.000004", profile: "full", retention_days: "90", hosted_index: "false" }]);
  assert.equal(t.el.querySelector('form.quote [name="profile"]'), null);
  const result = textOf(t.el.querySelector(".quote-result"));
  assert.ok(result.includes("$780.42") && result.includes("Hosted list price"), result);
  assert.match(result, /Base fee a month\s*\$20\.00/);
  assert.ok(result.includes("The base fee is charged once a month for the workspace"), result);
  assert.deepEqual(a11yProblems(document), []);
});

test("review and create: the index is made with the chosen profile, then the connection", async () => {
  const t = await open(
    { testConnection: answers("test_s3_pass"), discoverConnection: answers("discover"), previewConnection: answers("preview_s3"), estimateConnection: answers("estimate"), createIndex: () => Promise.resolve({ name: "aws-cloudtrail" }), createConnection: answers("create_s3") },
    Object.assign({ step: "access" }, S3),
  );
  t.fill("bucket", "logs-example");
  t.fill("role_arn", "arn:aws:iam::111122223333:role/trailgrep-logs-example-a7ea");
  await t.click("Continue"); // tests access, then discover
  await t.click("Use the prefix AWSLogs/111122223333/CloudTrail/");
  await t.click("Continue"); // preview
  await t.click("Continue"); // index
  const lean = t.el.querySelector('label[data-profile="lean"] input');
  lean.checked = true;
  fire(lean, "change");
  await t.click("Continue"); // backfill
  const box = t.field("backfill");
  box.checked = true;
  fire(box, "change");
  await tick(8);
  await t.click("Continue"); // review
  assert.equal(t.step(), "review");
  const text = textOf(t.el);
  for (const part of ["AWS CloudTrail", "logs-example", "AWSLogs/111122223333/CloudTrail/", "aws-cloudtrail (new, lean profile, kept 90 days)", "Yes, everything under the prefix"]) assert.ok(text.includes(part), part);
  assert.deepEqual(a11yProblems(document), []);

  await t.click("Create connection");
  assert.equal(t.errorOf("name"), "Give the connection a name.");
  assert.equal(t.calls("createConnection").length, 0);
  t.fill("name", "Production CloudTrail");
  await t.click("Create connection");
  assert.deepEqual(t.calls("createIndex")[0].args[0], { name: "aws-cloudtrail", profile: "lean", retention_days: 90 });
  const body = t.calls("createConnection")[0].args[0];
  assert.equal(body.name, "Production CloudTrail");
  assert.equal(body.index, "aws-cloudtrail");
  assert.equal(body.backfill, true);
  assert.equal(body.prefix, "AWSLogs/111122223333/CloudTrail/");
  assert.deepEqual(t.ctx.navigations.at(-1), { kind: "navigate", path: "/connections/" + payload("create_s3").id, query: { created: "1" } });
  assert.ok(textOf(document.getElementById("toasts")).includes("Connected Production CloudTrail"));
  assert.equal(globalThis.sessionStorage.getItem("trailgrep.connections.setup"), null, "the draft is forgotten once it is created");
});

test("create errors name the field: a taken name under Name, checks with the way back, an index under Index", async () => {
  const start = async (createConnection) => {
    const t = await open({ createIndex: () => Promise.resolve({}), createConnection }, Object.assign({ step: "review" }, S3));
    t.fill("name", "Production CloudTrail");
    await t.click("Create connection");
    return t;
  };
  const taken = await start(rejects("error_create_duplicate"));
  assert.ok(taken.errorOf("name").includes("already exists"));
  assert.equal(taken.field("name").value, "Production CloudTrail");
  assert.deepEqual(a11yProblems(document), []);

  const checks = await start(rejects("error_create_checks_failed"));
  assert.ok(textOf(checks.el).includes("Could not create the connection"));
  assert.ok(checks.el.querySelector('li[data-check="assume_role"]'));
  assert.deepEqual(a11yProblems(document), []);
  await checks.click("Go to the step to fix it");
  assert.equal(checks.step(), "access");
  assert.ok(checks.el.querySelector('li[data-check="assume_role"]'), "the failed checks are shown on the step that fixes them");

  const index = await start(rejects("error_create_index"));
  assert.ok(textOf(index.el).includes("The field to fix: index"));
  await index.click("Go to the step to fix it");
  assert.equal(index.step(), "index");
  assert.ok(index.errorOf("index").length > 10);
});

test("every step can go back without losing input, and a reload keeps it without secrets", async () => {
  const t = await open({ testConnection: answers("test_pull_pass"), previewConnection: answers("preview_pull") }, { source: "okta:system", step: "access" });
  assert.equal(t.field("api_token").getAttribute("type"), "password");
  t.fill("domain", "example.okta.com");
  t.fill("api_token", "00secretvalue");
  await t.click("Continue");
  assert.equal(t.step(), "preview");
  assert.deepEqual(t.calls("testConnection")[0].args[0].config, { domain: "example.okta.com", api_token: "00secretvalue" });
  assert.ok(textOf(t.el).includes("fetched from the vendor just now"));
  await t.click("Back");
  assert.equal(t.step(), "access");
  assert.equal(t.field("domain").value, "example.okta.com");
  assert.equal(t.field("api_token").value, "00secretvalue", "the secret is kept in the page while the flow is open");
  // The rail's finished steps are links back.
  await t.click("Continue");
  const done = t.el.querySelectorAll(".stepper-item.is-done button");
  assert.deepEqual(done.map((b) => textOf(b)), ["1Choose source (done)", "2Give access (done)"].map((s) => s.replace(/^\d/, "")));
  // The browser's Back changes the URL; the page follows.
  t.view.update(Object.assign({}, t.ctx, { query: { source: "okta:system", method: "pull", step: "access" } }));
  assert.equal(t.step(), "access");
  const stored = globalThis.sessionStorage.getItem("trailgrep.connections.setup");
  assert.ok(stored.includes("example.okta.com"));
  assert.equal(stored.includes("00secretvalue"), false, "a secret never rests in the browser");

  // A new page view (reload) starts from what was stored.
  const ctx = await makeCtx({ api: Object.assign({}, BASE), me: ME.admin, query: { source: "okta:system", step: "access" }, path: "/connections/new" });
  const again = page.render(ctx);
  document.getElementById("app").appendChild(again.el);
  await tick(5);
  assert.equal(fieldNamed(again.el, "domain").value, "example.okta.com");
  assert.equal(fieldNamed(again.el, "api_token").value, "");
});

test("API pull: a rejected credential shows the vendor's answer and the fix", async () => {
  const t = await open({ testConnection: answers("test_pull_fail") }, { source: "okta:system", step: "access" });
  t.fill("domain", "example.okta.com");
  t.fill("api_token", "wrong");
  await t.click("Test access");
  const failed = t.el.querySelector(".conn-check.is-fail");
  assert.ok(textOf(failed).includes("Fix:"));
  assert.ok(textOf(t.el).includes("Access does not work yet"));
  assert.deepEqual(a11yProblems(document), []);
});

test("HTTP push: create shows the endpoint and the token once, ready to copy", async () => {
  const t = await open({ createIndex: () => Promise.reject(Object.assign(new Error("exists"), { status: 409, code: "index_exists" })), createConnection: answers("create_push") }, { source: "custom:json", method: "push", step: "access" });
  assert.ok(textOf(t.el).includes("Trailgrep makes the endpoint and its token"));
  assert.deepEqual(a11yProblems(document), []);
  t.view.update(Object.assign({}, t.ctx, { query: { source: "custom:json", method: "push", step: "review" } }));
  t.fill("name", "App logs");
  await t.click("Create connection");
  const created = payload("create_push");
  assert.equal(t.calls("createConnection")[0].args[0].method, "push", "an index that already exists is not an error");
  const panel = t.el.querySelector("[data-created]");
  assert.ok(textOf(panel).includes(created.receiver.url));
  assert.ok(textOf(panel).includes(created.receiver.token));
  assert.ok(buttonNamed(panel, "Copy Token"));
  assert.ok(textOf(panel).includes("shown only this once"));
  assert.ok(textOf(panel).includes("curl -sS -X POST"));
  assert.equal(buttonNamed(panel, "Open the connection").getAttribute("href"), "#/connections/" + created.id);
  assert.equal(t.el.querySelector(".stepper"), null, "the steps are over");
  assert.deepEqual(a11yProblems(document), []);
  t.view.destroy();
  assert.equal(textOf(t.el).includes(created.receiver.token), false, "the token leaves the page with the person");
});

test("a catalog that cannot be loaded says so with Retry", async () => {
  const t = await open({ listSources: () => Promise.reject(Object.assign(new Error("The catalog could not be read."), { status: 500, code: "internal" })) });
  assert.ok(textOf(t.el.querySelector(".error-panel")).includes("Could not load the source catalog"));
  assert.ok(buttonNamed(t.el, "Retry"));
  assert.deepEqual(a11yProblems(document), []);
});
