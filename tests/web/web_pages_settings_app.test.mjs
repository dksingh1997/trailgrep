// Settings inside the real app: every section has its own route, the section list shows
// what the role may open, and a section the role lacks is refused by name.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { WEB, a11yProblems } from "./helpers.mjs";
import { boot } from "./appkit.mjs";

const { SECTIONS } = await import(join(WEB, "pages", "settings", "layout.js"));

test("an administrator opens every settings section from its own route", async (t) => {
  const app = await boot(t, { hash: "#/settings" });
  await app.until(() => app.document.querySelectorAll("a[data-section]").length === SECTIONS.length, "the settings overview");
  assert.deepEqual(app.currentNav(), ["Settings"]);
  for (const section of SECTIONS) {
    app.go("#" + section.path);
    await app.until(() => app.main().querySelector('[data-section="' + section.id + '"] h1') && app.hash() === "#" + section.path, section.label);
    await app.until(() => !app.main().querySelector('[aria-busy="true"]'), section.label + " to load");
    assert.equal(app.main().querySelector(".settings-nav a[aria-current=page]").textContent, section.label);
    assert.deepEqual(app.currentNav(), ["Settings"]);
    assert.deepEqual(a11yProblems(app.document), [], section.id);
  }
  app.go("#/settings/roles/analyst");
  await app.until(() => /This is a built-in role and cannot be changed/.test(app.text()), "a built-in role");
  app.go("#/settings/roles/new");
  await app.until(() => /In plain words/.test(app.text()) && app.main().querySelector('input[name="name"]'), "the new role editor");
  assert.deepEqual(a11yProblems(app.document), []);
  assert.deepEqual(app.errors, []);
});

test("an analyst sees only the sections the role holds and is refused the others by name", async (t) => {
  const app = await boot(t, { role: "analyst", hash: "#/settings" });
  await app.until(() => app.document.querySelectorAll("a[data-section]").length > 0, "the settings overview");
  assert.deepEqual(app.document.querySelectorAll("a[data-section]").map((a) => a.dataset.section), ["indexes", "sinks", "health", "ai"]);
  app.go("#/settings/users");
  await app.until(() => /Your role cannot open/.test(app.text()), "the forbidden page");
  assert.ok(/users:read/.test(app.text()));
  app.go("#/settings/sinks");
  await app.until(() => app.main().querySelector('[data-section="sinks"] h1'), "alert destinations");
  await app.until(() => !app.main().querySelector('[aria-busy="true"]'), "destinations to load");
  assert.deepEqual(app.main().querySelectorAll(".settings-nav a").map((a) => a.textContent), ["Indexes", "Alert destinations", "Health", "AI and MCP"]);
  assert.deepEqual(a11yProblems(app.document), []);
  assert.deepEqual(app.errors, []);
});
