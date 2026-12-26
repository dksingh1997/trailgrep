// pages/placeholder: the stand-in for a route with no page. It promises nothing that
// does not exist, and every link it offers is a real route the caller may open.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { installDom, textOf } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture, makeCtx } from "./helpers.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "placeholder.js"));
const { ROUTES } = await import(join(WEB, "routes.js"));
const ME = fixture("_me.json");

test("the stand-in page says there is no page here and promises nothing", async () => {
  const source = readFileSync(join(WEB, "pages", "placeholder.js"), "utf8");
  assert.doesNotMatch(source, /notebook/i, "there are no notebooks");
  assert.doesNotMatch(source, /It will hold|will be|coming soon/i);
  const ctx = await makeCtx({ me: ME.admin, path: "/settings/retention" });
  ctx.route = { title: "Retention", nav: "settings" };
  const el = page.render(ctx);
  document.getElementById("app").appendChild(el);
  assert.equal(textOf(el.querySelector("h1")), "Retention");
  assert.match(textOf(el), /There is no page at this address yet/);
  // Retention is on the Indexes page: that is where the main action goes.
  const links = el.querySelectorAll(".empty a, .empty-state a, a").filter((a) => a.getAttribute("href"));
  assert.equal(links[0].getAttribute("href"), "#/settings/indexes");
  assert.equal(textOf(links[0]), "Indexes and retention");
  assert.deepEqual(a11yProblems(document), []);
});

test("every page it can point at is a real route, and a role sees only what it may open", async () => {
  const paths = new Set(ROUTES.map((route) => route.path));
  for (const nav of ["alerts", "detections", "connections", "entities", "dashboards", "library", "settings", "nowhere"]) {
    const admin = await makeCtx({ me: ME.admin });
    admin.route = { title: "X", nav };
    for (const link of page.nearby(admin)) assert.ok(paths.has(link.path), nav + " points at " + link.path);
    assert.equal(page.nearby(admin).at(-1).path, "/");
  }
  const ingest = await makeCtx({ me: ME.ingest });
  ingest.route = { title: "Retention", nav: "settings" };
  assert.deepEqual(page.nearby(ingest).map((link) => link.path), ["/settings", "/"], "no link to a page the role cannot open");
});
