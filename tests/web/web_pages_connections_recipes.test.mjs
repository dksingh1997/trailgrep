// "Bring it with an open-source collector" (pages/connections/recipes.js): the section
// of the Choose step that lists, for the chosen source type, the vendor's own delivery,
// the open-source collectors and the built-in fallback, the recommended one first.
// Over the server's own answers: payloads/connections/recipes_*.json are what
// trailgrep.connections.recipes.answer() returns for suricata:eve, okta:system and
// aws:cloudtrail with the public URL https://trailgrep.example.com, and for suricata:eve
// on a server that does not know its address.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick } from "./fakedom.mjs";
import { WEB, fixture, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, payload, resetPage } from "./payloads/connections/kit.mjs";

const { document } = installDom();
const recipes = await import(join(WEB, "pages", "connections", "recipes.js"));
const page = await import(join(WEB, "pages", "connections", "setup.js"));
const { ENDPOINTS } = await import(join(WEB, "lib", "endpoints.js"));

const SOURCES = payload("sources").items;
const sourceOf = (id) => SOURCES.find((s) => s.id === id);

async function section(name, sourceId, opts) {
  resetPage(document);
  const api = { listSourceRecipes: typeof name === "function" ? name : answers(name) };
  const ctx = await makeCtx({ api, me: ME.admin, path: "/connections/new" });
  const el = recipes.recipesSection(ctx, sourceOf(sourceId), opts);
  document.getElementById("app").appendChild(el);
  await tick(5);
  return { ctx, el, cards: () => el.querySelectorAll(".conn-recipe") };
}

test("the endpoint is in the client's table and has a fixture of the server's shape", () => {
  assert.deepEqual(ENDPOINTS.listSourceRecipes, ["GET", "/v1/sources/{id}/recipes"]);
  const body = fixture("GET_v1_sources_ID_recipes.json");
  assert.ok(Array.isArray(body.items) && body.items.length >= 1);
  assert.equal(body.total, body.items.length);
  assert.equal(body.items.filter((r) => r.recommended).length, 1);
  assert.equal(body.items[0].recommended, true);
  for (const r of body.items) {
    for (const key of ["id", "tool", "tool_name", "title", "licence", "kind", "route", "lands_on", "language", "text", "steps", "docs_url"]) assert.ok(key in r, key);
    assert.equal(r.token_included, false, "the server never has the token");
  }
});

test("the recommended recipe comes first, then what works today, then what waits", () => {
  const items = [
    { id: "a", available: false },
    { id: "b", available: true },
    { id: "c", available: true, recommended: true },
    { id: "d", available: true },
  ];
  assert.deepEqual(recipes.orderRecipes(items).map((r) => r.id), ["c", "b", "d", "a"]);
  assert.deepEqual(recipes.orderRecipes(null), []);
  assert.equal(recipes.plain("Set `log_format = ENRICHED`."), "Set log_format = ENRICHED.");
  assert.equal(recipes.plain(null), "");
});

test("a person's steps: no API route, no code marks, and the connection this wizard makes", () => {
  for (const name of ["recipes_suricata", "recipes_okta", "recipes_cloudtrail"]) {
    for (const recipe of payload(name).items) {
      const steps = recipes.recipeSteps(recipe, "This source");
      assert.ok(steps.length >= 1, recipe.id);
      for (const step of steps) {
        assert.doesNotMatch(step, /\/v1\//, recipe.id + " names an API route: " + step);
        assert.doesNotMatch(step, /`/, recipe.id + " has code marks: " + step);
      }
      const ours = steps.filter((step) => step.startsWith("Connect This source here"));
      assert.equal(ours.length, 1, recipe.id);
      // A push needs the connection first, for its token; files are written first.
      assert.equal(steps.indexOf(ours[0]), recipe.lands_on === "push" ? 0 : steps.length - 1, recipe.id);
    }
  }
  const vector = payload("recipes_suricata").items[0];
  assert.ok(recipes.recipeSteps(vector, "Suricata EVE")[0].includes("by HTTP push"));
  assert.equal(recipes.hasConfiguration(vector), true);
  assert.equal(recipes.hasConfiguration(payload("recipes_cloudtrail").items[0]), false, "a vendor's delivery has nothing to paste");
});

test("a source with collectors: the recommended one open with its configuration and a copy button", async () => {
  const t = await section("recipes_suricata", "suricata:eve");
  assert.deepEqual(t.ctx.calls.map((c) => [c.name, c.args]), [["listSourceRecipes", ["suricata:eve"]]]);
  assert.equal(textOf(t.el.querySelector("h3")), "Bring it with an open-source collector");
  const cards = t.cards();
  const served = payload("recipes_suricata").items;
  assert.equal(cards.length, served.length);
  assert.deepEqual(cards.map((c) => c.dataset.recipe), served.map((r) => r.id));
  const first = cards[0];
  assert.equal(first.dataset.tool, "vector");
  assert.ok(first.classList.contains("is-recommended"));
  assert.ok(textOf(first).includes("Recommended") && textOf(first).includes("Open source"));
  assert.ok(textOf(first).includes("Licence: MPL-2.0"));
  assert.ok(textOf(first).includes("Splunk HEC endpoint of a push connection"));
  assert.equal(first.querySelector(".code-pre code").textContent, served[0].text, "the configuration is the server's, line for line");
  assert.ok(textOf(first.querySelector(".code-pre")).includes("endpoint: https://trailgrep.example.com"));
  const copy = first.querySelector(".code-head button");
  assert.ok(copy, "a copy button");
  assert.equal(copy.getAttribute("aria-label") || textOf(copy), "Copy Vector configuration");
  assert.ok(textOf(first.querySelector(".conn-left")).includes("<token>"), "what is left to fill in is named");
  assert.equal(first.querySelector("a").getAttribute("href"), served[0].docs_url);
  assert.equal(first.querySelector("a").getAttribute("rel"), "noopener noreferrer");
  // The others are one disclosure away, so the step stays short.
  const more = t.el.querySelector("details.conn-recipes-more");
  assert.equal(textOf(more.querySelector("summary")), served.length - 1 + " other ways");
  assert.equal(more.querySelectorAll(".conn-recipe").length, served.length - 1);
  assert.equal(t.el.querySelectorAll(".is-recommended").length, 1);
  assert.equal(first.closest("details"), null);
  assert.equal(t.el.querySelector(".conn-recipes-body").getAttribute("aria-busy"), "false");
  assert.deepEqual(a11yProblems(document), []);
});

test("a server that does not know its address: the page's host is filled in", async () => {
  const bare = payload("recipes_suricata_no_host").items[0];
  assert.ok(bare.text.includes("<host>"));
  const t = await section("recipes_suricata_no_host", "suricata:eve", { known: { host: "siem.example.com" } });
  const shown = textOf(t.cards()[0].querySelector(".code-pre"));
  assert.ok(shown.includes("endpoint: http://siem.example.com:8280") && !shown.includes("<host>"));
  const unknown = await section("recipes_suricata_no_host", "suricata:eve");
  assert.ok(textOf(unknown.cards()[0].querySelector(".conn-left")).includes("<host>"), "without a host it is named as left to fill in");
});

test("a pulled source whose records are read from files: Grove is recommended and the built-in collector is the other way", async () => {
  const t = await section("recipes_okta", "okta:system");
  const cards = t.cards();
  assert.deepEqual(cards.map((c) => c.dataset.recipe), ["grove", "built_in"]);
  const grove = cards[0];
  assert.ok(textOf(grove).includes("Recommended") && textOf(grove).includes("Licence: MPL-2.0"));
  assert.ok(!textOf(grove).includes("Not yet"));
  assert.equal(grove.querySelector(".notice"), null, "nothing stands in its way");
  assert.ok(textOf(grove.querySelector(".code-pre")).includes("\"connector\": \"okta_system_log\""));
  assert.ok(grove.querySelectorAll("ol li").map(textOf).some((step) => step.startsWith("Connect Okta System Log here as a bucket")));
  const builtIn = cards[1];
  assert.ok(textOf(builtIn).includes("Built in") && !textOf(builtIn).includes("Recommended"));
  assert.equal(builtIn.querySelector(".code-pre"), null, "the wizard asks for the fields; no request body is shown");
  assert.ok(textOf(builtIn).includes("Connect Okta System Log here by API pull."));
  assert.equal(textOf(t.el.querySelector("summary")), "1 other way");
  assert.deepEqual(a11yProblems(document), []);
});

test("a recipe that ends at a connection the source type refuses says why it must wait", async () => {
  // No shipped source type is in this state today, so this answer is made by hand from
  // the server's own for Okta: the order and the words are those the server gives when
  // a source type refuses the connection a recipe ends at.
  const answer = JSON.parse(JSON.stringify(payload("recipes_okta")));
  const waiting = Object.assign(answer.items.find((r) => r.id === "grove"), {
    available: false, recommended: false,
    unavailable_reason: "Okta System Log accepts only API pull connections today, so Trailgrep refuses the bucket connection this recipe ends at. Until the source type accepts it, files written by this collector can be indexed as custom:json, without this source type's field names and rules.",
  });
  const builtIn = Object.assign(answer.items.find((r) => r.id === "built_in"), { recommended: true });
  Object.assign(answer, { items: [builtIn, waiting], recommended: "built_in" });
  const t = await section(() => Promise.resolve(answer), "okta:system");
  const cards = t.cards();
  assert.deepEqual(cards.map((c) => c.dataset.recipe), ["built_in", "grove"]);
  assert.ok(textOf(cards[0]).includes("Recommended") && textOf(cards[0]).includes("Built in"));
  const grove = cards[1];
  assert.ok(textOf(grove).includes("Not yet") && textOf(grove).includes("Licence: MPL-2.0"));
  assert.ok(textOf(grove.querySelector(".notice")).includes("accepts only API pull connections today"));
  assert.ok(textOf(grove.querySelector(".code-pre")).includes("\"connector\": \"okta_system_log\""));
  assert.equal(textOf(t.el.querySelector("summary")), "1 other way");
  assert.deepEqual(a11yProblems(document), []);
});

test("a source the vendor delivers: nothing to run and nothing to paste", async () => {
  const t = await section("recipes_cloudtrail", "aws:cloudtrail");
  const cards = t.cards();
  assert.equal(cards.length, 1);
  assert.equal(t.el.querySelector("details"), null);
  assert.ok(textOf(cards[0]).includes("Nothing to run") && textOf(cards[0]).includes("Recommended"));
  assert.equal(cards[0].querySelector(".code-pre"), null);
  assert.equal(cards[0].querySelector("a"), null, "a path in the docs folder is not a link");
  const steps = cards[0].querySelectorAll("ol li").map(textOf);
  assert.ok(steps[0].includes("CloudTrail"));
  assert.ok(steps.at(-1).startsWith("Connect AWS CloudTrail here as a bucket"));
});

test("loading, an empty answer and a failure never block the step", async () => {
  let release;
  const wait = new Promise((resolve) => (release = resolve));
  const t = await section(() => wait, "suricata:eve");
  assert.equal(t.el.querySelector(".conn-recipes-body").getAttribute("aria-busy"), "true");
  assert.ok(t.el.querySelector('[role="status"][aria-label="Loading"]'), "a skeleton while the request is out");
  release({ items: [], next: null, total: 0 });
  await tick(5);
  assert.ok(textOf(t.el).includes("No recipe is known for Suricata EVE yet."));

  const failed = await section(() => Promise.reject(Object.assign(new Error("The server is restarting."), { status: 503, code: "unavailable" })), "suricata:eve");
  const line = failed.el.querySelector('[data-state="failed"]');
  assert.equal(textOf(line), "The collector recipes could not be loaded: The server is restarting. The ways to connect above still work.");
  assert.equal(failed.el.querySelector(".notice"), null, "one quiet line, not an alarm");
  assert.equal(failed.cards().length, 0);
});

test("the Choose step shows the section under the ways to connect, and asks once per source", async () => {
  resetPage(document);
  const api = {
    listSources: answers("sources"),
    listIndexes: () => Promise.resolve({ items: [], next: null }),
    listSourceRecipes: (id) => Promise.resolve(payload(id === "okta:system" ? "recipes_okta" : "recipes_suricata")),
  };
  const ctx = await makeCtx({ api, me: ME.admin, query: { source: "suricata:eve" }, path: "/connections/new" });
  const view = page.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(8);
  const el = view.el;
  assert.equal(el.querySelector(".conn-step").dataset.step, "choose");
  const headings = el.querySelectorAll("h3").map(textOf);
  assert.ok(headings.indexOf("Bring it with an open-source collector") > headings.indexOf("How do you want to connect it?"));
  assert.equal(el.querySelectorAll(".conn-recipe").length, payload("recipes_suricata").items.length);
  const asked = () => ctx.calls.filter((c) => c.name === "listSourceRecipes").map((c) => c.args[0]);
  assert.deepEqual(asked(), ["suricata:eve"]);
  // Another way of connecting the same source redraws the facts, not the recipes.
  view.update(Object.assign({}, ctx, { query: { source: "suricata:eve", method: "s3", step: "choose" } }));
  await tick(8);
  assert.deepEqual(asked(), ["suricata:eve"]);
  // Another source asks for its own.
  view.update(Object.assign({}, ctx, { query: { source: "okta:system", step: "choose" } }));
  await tick(8);
  assert.deepEqual(asked(), ["suricata:eve", "okta:system"]);
  assert.deepEqual(el.querySelectorAll(".conn-recipe").map((c) => c.dataset.recipe), ["grove", "built_in"]);
  assert.deepEqual(a11yProblems(document), []);
});

test("without the section's endpoint the Choose step still works", async () => {
  resetPage(document);
  const api = { listSources: answers("sources"), listIndexes: () => Promise.resolve({ items: [], next: null }) };
  const ctx = await makeCtx({ api, me: ME.admin, query: { source: "aws:cloudtrail" }, path: "/connections/new" });
  const view = page.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(8);
  assert.ok(textOf(view.el).includes("How do you want to connect it?"));
  assert.ok(textOf(view.el).includes("The collector recipes could not be loaded. The ways to connect above still work."));
  assert.equal(view.el.querySelectorAll(".conn-method").length >= 1, true);
});
