// Log files on Google Cloud Storage and Azure Blob Storage (pages/connections/
// setup_storage.js): the type of storage, its own fields, the commands the server writes
// and its note that they were not run against a real account, "Test access", and the
// same types on the Storage accounts tab and a connection's page. Also the two settings
// that let a pull connection reach the server's own network. Over the server's own
// answers (payloads/connections/capture_intake.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, fieldNamed, payload, rejects, resetPage, settingsPayload } from "./payloads/connections/kit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "connections", "setup.js"));
const detail = await import(join(WEB, "pages", "connections", "detail.js"));
const list = await import(join(WEB, "pages", "connections", "index.js"));
const m = await import(join(WEB, "pages", "connections", "model.js"));
const overlays = () => document.getElementById("overlays");

// POST /v1/storage-accounts/link: with the type alone it describes the fields; with the
// names it writes the commands.
const link = (body) => Promise.resolve(payload(body.type === "azure" ? "cloud_link_azure" : body.bucket ? "cloud_link_gcs" : "cloud_link_gcs_blank"));

const BASE = {
  listSources: answers("cloud_sources"),
  listStorageAccounts: () => Promise.resolve({ items: [], next: null }),
  listIndexes: () => Promise.resolve({ items: [], next: null }),
  getSetting: () => Promise.resolve(settingsPayload("setting_pricing")),
  linkStorageAccount: link,
};

async function open(api, query, me) {
  resetPage(document);
  const ctx = await makeCtx({ api: Object.assign({}, BASE, api), me: me || ME.admin, query: query || {}, path: "/connections/new" });
  const view = page.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(8);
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
    errorOf: (name) => textOf(fieldNamed(el, name).closest(".field, .field-secret").querySelector(".field-error")),
    calls: (name) => ctx.calls.filter((c) => c.name === name),
  };
}

const GCS = { source: "gcp:audit", method: "s3", step: "access" };
const AZURE = { source: "azure:activity", method: "s3", step: "access" };
const HMAC_ID = "GOOG1EXAMPLEACCESSIDEXAMPLEACCESSIDEXAMPLEACCESSIDEXAMPLE0001";

test("a draft's storage account is sent as its type takes it, and its keys never rest in the browser", () => {
  const draft = m.newDraft({ id: "azure:activity" }, "s3");
  draft.storage_type = "azure";
  Object.assign(draft.account, { account: " exampleorglogs ", container: "insights-activity-logs", sas_token: "sv=2022&sig=one", account_key: "a2V5", bucket: "left-over" });
  draft.credential_expires_at = "2027-12-20T00:00:00Z";
  assert.deepEqual(m.draftBody(draft).storage_account, { type: "azure", account: "exampleorglogs", container: "insights-activity-logs", sas_token: "sv=2022&sig=one" });
  assert.equal(m.draftBody(draft).credential_expires_at, "2027-12-20T00:00:00Z");
  draft.azure_secret = "account_key";
  assert.deepEqual(m.draftBody(draft).storage_account, { type: "azure", account: "exampleorglogs", container: "insights-activity-logs", account_key: "a2V5" });
  const kept = JSON.stringify(m.persistableDraft(draft, []));
  assert.equal(kept.includes("a2V5") || kept.includes("sig=one"), false);
  draft.storage_type = "gcs";
  Object.assign(draft.account, { bucket: "example-org-audit-logs", access_key_id: HMAC_ID, secret_access_key: "hmac-secret" });
  assert.deepEqual(m.draftBody(draft).storage_account, { type: "gcs", bucket: "example-org-audit-logs", access_key_id: HMAC_ID, secret_access_key: "hmac-secret" });
  assert.equal(m.draftBody(draft).credential_expires_at, undefined);
  assert.equal(m.accountLabel({ type: "azure", account: "exampleorglogs", container: "insights-activity-logs", name: "Activity" }), "Activity (exampleorglogs/insights-activity-logs)");
});

test("Google Cloud Storage: its own fields, the commands, and the note that they were not run", async () => {
  const t = await open({}, GCS);
  assert.deepEqual(t.el.querySelectorAll(".segmented button").map((b) => textOf(b)), ["Amazon S3", "Google Cloud Storage", "Azure Blob Storage"]);
  assert.equal(buttonNamed(t.el, "Google Cloud Storage").getAttribute("aria-pressed") || buttonNamed(t.el, "Google Cloud Storage").getAttribute("aria-checked"), "true", "Google's own logs start on Cloud Storage");
  assert.deepEqual(t.calls("linkStorageAccount")[0].args[0], { type: "gcs" }, "the server describes the fields of the type");
  for (const name of ["bucket", "project", "prefix", "access_key_id", "secret_access_key", "endpoint"]) assert.ok(t.field(name), name);
  assert.equal(t.field("role_arn"), null, "no role: Cloud Storage signs in with an HMAC key");
  assert.equal(t.field("secret_access_key").getAttribute("type"), "password");
  assert.ok(textOf(t.field("access_key_id").closest(".field")).includes("HMAC access ID"));
  assert.deepEqual(a11yProblems(document), []);

  t.fill("bucket", "example-org-audit-logs");
  t.fill("project", "example-project");
  t.fill("prefix", "cloudaudit.googleapis.com/");
  await t.click("Show the commands");
  assert.deepEqual(t.calls("linkStorageAccount")[1].args[0], { type: "gcs", prefix: "cloudaudit.googleapis.com/", bucket: "example-org-audit-logs", project: "example-project" });
  const panel = t.el.querySelector('.conn-role[data-storage="gcs"]');
  const answer = payload("cloud_link_gcs");
  assert.ok(textOf(panel).includes(answer.not_run), "the commands were not run against a real account, and the page says so");
  assert.ok(textOf(panel).includes("gcloud storage hmac create trailgrep-reader@example-project.iam.gserviceaccount.com"));
  assert.ok(buttonNamed(panel, "Copy gcloud commands"));
  assert.ok(textOf(panel).includes("roles/storage.objectViewer"));
  assert.ok(textOf(panel).includes("not run against a real Google Cloud Storage bucket"), "what is not built is listed");
  assert.equal(textOf(panel).includes("POST /v1/"), false, "no API route in what a person reads");
  assert.deepEqual(a11yProblems(document), []);
});

test("Google Cloud Storage: test access sends the HMAC key; a refusal lands under its field; a pass moves on", async () => {
  let refuse = true;
  const t = await open({ testConnection: () => (refuse ? rejects("error_cloud_test_gcs_key")() : Promise.resolve(payload("cloud_test_gcs_pass"))), discoverConnection: answers("cloud_discover_gcs") }, GCS);
  t.fill("bucket", "example-org-audit-logs");
  await t.click("Test access");
  assert.ok(t.errorOf("access_key_id").includes("A Google Cloud Storage account needs an HMAC key"));
  assert.equal(t.field("bucket").value, "example-org-audit-logs", "the input is kept");
  assert.deepEqual(a11yProblems(document), []);

  refuse = false;
  t.fill("access_key_id", HMAC_ID);
  t.fill("secret_access_key", "exampleHmacSecret");
  await t.click("Continue");
  assert.deepEqual(t.calls("testConnection").at(-1).args[0].storage_account, { type: "gcs", bucket: "example-org-audit-logs", access_key_id: HMAC_ID, secret_access_key: "exampleHmacSecret" });
  assert.equal(t.step(), "discover");
  t.view.destroy();
  const stored = globalThis.sessionStorage.getItem("trailgrep.connections.setup");
  assert.ok(stored.includes("example-org-audit-logs"));
  assert.equal(stored.includes("exampleHmacSecret"), false, "the secret is not kept in the browser");
});

test("Google Cloud Storage: a failed check says what Google answered and the fix", async () => {
  const t = await open({ testConnection: answers("cloud_test_gcs_fail") }, GCS);
  t.fill("bucket", "example-org-audit-logs");
  await t.click("Test access");
  const failed = t.el.querySelector(".conn-check.is-fail");
  assert.ok(textOf(failed).includes("Google rejected the HMAC key"));
  assert.ok(textOf(failed).includes("Fix:"));
  assert.equal(t.step(), "access");
  assert.deepEqual(a11yProblems(document), []);
});

test("Azure Blob Storage: a SAS token with its end date or the account key, never both; hourly blobs are late", async () => {
  const t = await open({ testConnection: rejects("error_cloud_test_azure_none") }, AZURE);
  assert.ok(textOf(t.el).includes("Give Trailgrep read access to the container"));
  for (const name of ["account", "container", "resource_group", "prefix", "sas_token", "credential_expires_at", "endpoint"]) assert.ok(t.field(name), name);
  assert.equal(t.field("account_key"), null);
  assert.ok(textOf(t.el).includes("these events can be searched 10 to 70 minutes after Azure wrote them"));
  t.fill("account", "exampleorglogs");
  t.fill("container", "insights-activity-logs");
  await t.click("Show the commands");
  const panel = t.el.querySelector('.conn-role[data-storage="azure"]');
  assert.ok(textOf(panel).includes(payload("cloud_link_azure").not_run));
  assert.ok(textOf(panel).includes("az storage container generate-sas"));
  assert.ok(textOf(panel).includes("Other ways to sign in"));
  assert.equal(t.field("credential_expires_at").value, "2027-12-20", "the end date of the policy the commands make");
  assert.deepEqual(a11yProblems(document), []);

  await t.click("Test access");
  assert.ok(t.errorOf("sas_token").includes("An Azure Blob Storage account needs"), "the refusal is under the secret that is shown");
  t.fill("sas_token", "sv=2022-11-02&sr=c&sp=rl&sig=Example");
  await t.click("Test access");
  const sent = t.calls("testConnection").at(-1).args[0];
  assert.deepEqual(sent.storage_account, { type: "azure", account: "exampleorglogs", container: "insights-activity-logs", sas_token: "sv=2022-11-02&sr=c&sp=rl&sig=Example" });
  assert.equal(sent.credential_expires_at, "2027-12-20T00:00:00Z");

  await t.click("The storage account key");
  assert.equal(t.field("sas_token"), null);
  assert.ok(textOf(t.el).includes("The account key can read and write the whole storage account"));
  t.fill("account_key", "ZXhhbXBsZS1hY2NvdW50LWtleQ==");
  await t.click("Test access");
  assert.deepEqual(t.calls("testConnection").at(-1).args[0].storage_account, { type: "azure", account: "exampleorglogs", container: "insights-activity-logs", account_key: "ZXhhbXBsZS1hY2NvdW50LWtleQ==" });
  assert.deepEqual(a11yProblems(document), []);
});

test("the type can be changed; a bad name is said under its field; Amazon S3 is as before", async () => {
  const t = await open({ linkStorageAccount: (body) => (body.bucket ? rejects("error_cloud_link_bucket")() : link(body)) }, GCS);
  t.fill("bucket", "gs://example-org-audit-logs");
  await t.click("Show the commands");
  assert.ok(t.errorOf("bucket").includes("no gs:// in front"));
  assert.equal(t.field("bucket").value, "gs://example-org-audit-logs");
  assert.deepEqual(a11yProblems(document), []);

  await t.click("Amazon S3");
  assert.ok(t.field("role_arn"), "the role and the external ID are Amazon's way in");
  assert.ok(buttonNamed(t.el, "Show the role to create"));
  assert.equal(t.field("access_key_id"), null);
  assert.deepEqual(a11yProblems(document), []);
  await t.click("Azure Blob Storage");
  assert.ok(t.field("container"));
});

test("a linked Cloud Storage bucket is offered under its own type", async () => {
  const t = await open({ listStorageAccounts: answers("cloud_storage_accounts"), testConnection: answers("cloud_test_gcs_pass"), discoverConnection: answers("cloud_discover_gcs") }, GCS);
  await t.click("Use a linked bucket");
  const account = payload("cloud_storage_accounts").items[0];
  assert.deepEqual(t.field("storage_account_id").querySelectorAll("option").map((o) => o.value), [account.id], "the Azure container is not a bucket to choose here");
  await t.click("Continue");
  assert.equal(t.calls("testConnection")[0].args[0].storage_account_id, account.id);
  assert.equal(t.calls("testConnection")[0].args[0].storage_account, undefined);
  assert.equal(t.step(), "discover");
});

test("Storage accounts: each type shows what it is, and no secret", async () => {
  resetPage(document);
  const ctx = await makeCtx({ api: { listStorageAccounts: answers("cloud_storage_accounts") }, me: ME.analyst, query: { tab: "storage" }, path: "/connections" });
  const view = list.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(8);
  const [gcs, azure] = payload("cloud_storage_accounts").items;
  const first = textOf(view.el.querySelector('li[data-account="' + gcs.id + '"]'));
  for (const part of ["Google Cloud Storage", "example-org-audit-logs", HMAC_ID, "Stored, encrypted", "Found by listing the prefix once a minute"]) assert.ok(first.includes(part), part);
  const second = textOf(view.el.querySelector('li[data-account="' + azure.id + '"]'));
  for (const part of ["Azure Blob Storage", "exampleorglogs", "insights-activity-logs", "The storage account key"]) assert.ok(second.includes(part), part);
  assert.equal(textOf(view.el).includes("********"), false);
  assert.deepEqual(a11yProblems(document), []);
});

test("a connection on Azure: its settings say where it reads, and rotate takes the new secret", async () => {
  resetPage(document);
  const connection = payload("cloud_connection_azure");
  let refuse = true;
  const ctx = await makeCtx({
    api: { getConnection: () => Promise.resolve(connection), getConnectionHealth: answers("health_s3"), listBackfills: () => Promise.resolve({ items: [], next: null }), rotateConnection: () => (refuse ? rejects("error_cloud_rotate_azure_empty")() : Promise.resolve(payload("cloud_rotate_azure"))) },
    me: ME.admin,
    query: { tab: "settings" },
    params: { id: connection.id },
    path: "/connections/x",
  });
  const view = detail.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(10);
  const settings = textOf(view.el.querySelector(".conn-settings"));
  for (const part of ["Azure Blob Storage", "exampleorglogs", "insights-activity-logs", "sas token", "expires 2036-12-31"]) assert.ok(settings.includes(part), part);
  assert.equal(settings.includes("Role"), false, "no role for Azure");

  fire(buttonNamed(view.el, "Rotate credentials"), "click");
  await tick(2);
  const dialog = overlays().querySelector('[role="dialog"]');
  assert.ok(fieldNamed(dialog, "sas_token"), "it signs in with a SAS token today");
  assert.equal(fieldNamed(dialog, "role_arn"), null);
  assert.deepEqual(a11yProblems(document), []);
  fire(buttonNamed(dialog, "Rotate"), "click");
  await tick(8);
  assert.ok(textOf(fieldNamed(dialog, "sas_token").closest(".field, .field-secret").querySelector(".field-error")).includes("Send the new credential"), "the refusal is under the secret");
  fire(buttonNamed(dialog, "The storage account key"), "click");
  type(fieldNamed(dialog, "account_key"), "ZXhhbXBsZS1hY2NvdW50LWtleQ==");
  refuse = false;
  fire(buttonNamed(dialog, "Rotate"), "click");
  await tick(8);
  assert.deepEqual(ctx.calls.filter((c) => c.name === "rotateConnection").at(-1).args, [connection.id, { account_key: "ZXhhbXBsZS1hY2NvdW50LWtleQ==" }]);
  assert.equal(overlays().querySelector('[role="dialog"]'), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("an API pull: reaching the server's own network is offered to settings:write only, and is off", async () => {
  const pass = answers("test_pull_pass");
  const t = await open({ listSources: answers("sources"), testConnection: pass, previewConnection: answers("preview_pull") }, { source: "okta:system", step: "access" });
  assert.equal(t.field("allow_private").checked, false);
  assert.equal(t.field("allow_http").checked, false);
  const words = textOf(t.el.querySelector(".conn-network"));
  assert.ok(words.includes("Lets this connection call an address on the Trailgrep server's own network"));
  assert.ok(words.includes("Lets this connection call an address without TLS"));
  assert.equal(words.match(/written to the audit log/g).length, 2, "each says that turning it on is audited");
  t.fill("domain", "example.okta.com");
  t.fill("api_token", "00secretvalue");
  await t.click("Test access");
  assert.deepEqual(t.calls("testConnection")[0].args[0].config, { domain: "example.okta.com", api_token: "00secretvalue" }, "nothing extra is sent while both are off");
  const box = t.field("allow_private");
  box.checked = true;
  fire(box, "change");
  await t.click("Test access");
  assert.deepEqual(t.calls("testConnection")[1].args[0].config, { domain: "example.okta.com", api_token: "00secretvalue", allow_private: true });
  box.checked = false;
  fire(box, "change");
  await t.click("Test access");
  assert.equal("allow_private" in t.calls("testConnection")[2].args[0].config, false);
  assert.deepEqual(a11yProblems(document), []);

  // connections:write without settings:write: the two are not offered.
  const me = Object.assign({}, ME.admin, { permissions: ["connections:read", "connections:write", "indexes:read"] });
  const plain = await open({ listSources: answers("sources"), testConnection: pass }, { source: "okta:system", step: "access" }, me);
  assert.ok(plain.field("domain"));
  assert.equal(plain.field("allow_private"), null);
  assert.equal(plain.el.querySelector(".conn-network"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("an address the server will not call is said in plain words, with the fix", async () => {
  const fail = payload("test_pull_fail");
  const refused = Object.assign({}, fail, { checks: fail.checks.map((check) => (check.status === "fail" ? Object.assign({}, check, { cause: "address_not_allowed", detail: "Trailgrep did not connect: the address is private.", fix: 'An administrator can add "allow_private": true to the connection\'s config.' }) : check)) });
  const t = await open({ listSources: answers("sources"), testConnection: () => Promise.resolve(refused) }, { source: "okta:system", step: "access" });
  t.fill("domain", "10.0.0.5");
  t.fill("api_token", "x");
  await t.click("Test access");
  const failed = textOf(t.el.querySelector(".conn-check.is-fail"));
  assert.ok(failed.includes("This address is private, local or a cloud metadata address, so the server will not call it."));
  assert.ok(failed.includes("Fix: Enter the public https address of the service."));
  assert.ok(failed.includes("\u201cAllow private addresses\u201d"));
  assert.equal(failed.includes('"allow_private": true'), false, "the setting is named as the page names it");
  assert.deepEqual(a11yProblems(document), []);
});

test("a pull connection's settings: the two are saved only when changed, and locked without settings:write", async () => {
  const connection = Object.assign({}, payload("connection_pull"), { config: Object.assign({}, payload("connection_pull").config, { allow_private: true }) });
  const render = async (me) => {
    resetPage(document);
    const ctx = await makeCtx({ api: { getConnection: () => Promise.resolve(connection), getConnectionHealth: answers("health_pull"), updateConnection: answers("update") }, me, query: { tab: "settings" }, params: { id: connection.id }, path: "/connections/x" });
    const view = detail.render(ctx);
    document.getElementById("app").appendChild(view.el);
    await tick(10);
    return { ctx, el: view.el };
  };
  const admin = await render(ME.admin);
  assert.equal(fieldNamed(admin.el, "allow_private").checked, true);
  assert.ok(textOf(admin.el.querySelector(".conn-settings")).includes("Private addresses"));
  fire(admin.el.querySelector(".conn-settings form"), "submit");
  await tick(8);
  assert.equal("config" in admin.ctx.calls.find((c) => c.name === "updateConnection").args[1], false, "an ordinary save sends no network setting");
  const http = fieldNamed(admin.el, "allow_http");
  http.checked = true;
  fire(http, "change");
  fire(admin.el.querySelector(".conn-settings form"), "submit");
  await tick(8);
  assert.deepEqual(admin.ctx.calls.filter((c) => c.name === "updateConnection").at(-1).args[1].config, { allow_private: true, allow_http: true });
  assert.deepEqual(a11yProblems(document), []);

  const limited = await render(Object.assign({}, ME.admin, { permissions: ["connections:read", "connections:write"] }));
  assert.equal(limited.el.querySelector("form"), null, "the server would refuse the change, so it is not offered");
  assert.ok(textOf(limited.el).includes("Changing its settings needs the permission settings:write."));
  assert.deepEqual(a11yProblems(document), []);
});
