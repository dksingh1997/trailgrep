// Connections inside the real app: the routes load the pages, the navigation marks the
// area, and a role without connections:write is refused the setup flow.

import test from "node:test";
import assert from "node:assert/strict";
import { a11yProblems } from "./helpers.mjs";
import { boot, SERVER_WORK_WAIT_MS } from "./appkit.mjs";

test("an administrator opens Connections, the catalog, the setup flow and a missing connection", async (t) => {
  const app = await boot(t, { hash: "#/connections" });
  await app.until(() => /Where logs come from/.test(app.text()), "the Connections page");
  assert.deepEqual(app.currentNav(), ["Connections"]);
  assert.equal(app.title(), "Connections \u00b7 Trailgrep");
  await app.until(() => !app.main().querySelector('[aria-busy="true"]'), "the list to load", SERVER_WORK_WAIT_MS);
  assert.deepEqual(a11yProblems(app.document), []);

  app.go("#/connections?tab=catalog");
  await app.until(() => app.document.querySelectorAll("li[data-source]").length > 20, "the catalog");
  assert.ok(app.document.querySelector('li[data-source="aws:cloudtrail"]'));
  assert.deepEqual(a11yProblems(app.document), []);

  app.go("#/connections/new?source=aws%3Acloudtrail&step=choose");
  await app.until(() => /How do you want to connect it/.test(app.text()), "the setup flow");
  assert.equal(app.title(), "Connect a source \u00b7 Trailgrep");
  assert.deepEqual(app.currentNav(), ["Connections"]);
  assert.deepEqual(a11yProblems(app.document), []);

  app.go("#/connections/con_does_not_exist");
  await app.until(() => /Could not load the connection/.test(app.text()), "a connection that does not exist");
  assert.deepEqual(a11yProblems(app.document), []);
  assert.deepEqual(app.errors, []);
});

test("a role without connections:write is refused the setup flow and sees no Connect button", async (t) => {
  const app = await boot(t, { role: "analyst", hash: "#/connections" });
  await app.until(() => /Where logs come from/.test(app.text()), "the Connections page");
  await app.until(() => !app.main().querySelector('[aria-busy="true"]'), "the list to load", SERVER_WORK_WAIT_MS);
  assert.equal(app.main().querySelectorAll("a, button").some((b) => /^Connect a source$/.test(b.textContent.trim())), false);
  app.go("#/connections/new");
  await app.until(() => /Your role cannot open/.test(app.text()), "the forbidden page");
  assert.ok(/connections:write/.test(app.text()), "it names the missing permission");
  assert.deepEqual(app.errors, []);
});
