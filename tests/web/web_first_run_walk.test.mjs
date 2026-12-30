// The first hour in an empty workspace, against the real server: every page is opened
// right after setup with no source connected. Each one must show something useful: no
// error, no blank page, and where there is nothing yet, an empty state with at most one
// primary action that leads to the next useful step
// (connect a source, see events, turn on a rule pack, add a destination, invite the team).

import test from "node:test";
import assert from "node:assert/strict";
import { textOf, tick, fire, type, findByText } from "./fakedom.mjs";
import { a11yProblems } from "./helpers.mjs";
import { boot, SERVER_WORK_WAIT_MS } from "./appkit.mjs";

const SHOW = process.env.TRAILGREP_WALK_SHOW === "1";

// The page, and where the primary action of its empty state must lead (null: the page
// has content of its own in an empty workspace, or nothing to act on).
const PAGES = [
  ["#/search", /#\/connections/],
  ["#/alerts", null],
  ["#/alerts/cases", null],
  ["#/alerts/playbooks", /#\/alerts\/playbooks\/new/],
  ["#/detections", /tab=packs/],
  ["#/detections?tab=packs", null],
  ["#/detections?tab=coverage", /tab=packs/],
  ["#/detections?tab=backtest", null],
  ["#/connections", /tab=catalog|#\/connections\/new/],
  ["#/connections?tab=catalog", null],
  ["#/connections?tab=storage", null],
  ["#/connections?tab=backfills", null],
  ["#/entities", /#\/connections/],
  ["#/dashboards", null],
  ["#/dashboards/reports", /#\/dashboards\/reports\/new/],
  ["#/dashboards/compliance", null],
  ["#/library", null],
  ["#/library?tab=lookups", null],
  ["#/library?tab=feeds", null],
  ["#/settings/users", null],
  ["#/settings/roles", null],
  ["#/settings/api-keys", null],
  ["#/settings/sso", null],
  ["#/settings/sinks", null],
  ["#/settings/indexes", null],
  ["#/settings/usage", /#\/connections/],
  ["#/alerts?status=all", /#\/detections\?tab=packs/],
  ["#/settings/audit", null],
  ["#/settings/health", null],
  ["#/settings/ai", null],
];

async function settle(app) {
  // Loading states are skeletons or aria-busy blocks; the page is ready when none is left.
  // Every page here is opened for the first time on its server, and the first list of
  // connections reads the thousand files of the rule packs: the server's work, and its limit.
  await app.until(() => app.main() && app.main().querySelectorAll('.skeleton, [aria-busy="true"]').length === 0 && textOf(app.main()).trim().length > 0, "the page " + app.hash() + " to finish loading", SERVER_WORK_WAIT_MS);
  await tick(20);
}

// An empty state inside a hidden tab panel is not on screen.
function shown(node) {
  for (let n = node; n && n.nodeType === 1; n = n.parentNode) if (n.hidden || n.getAttribute("hidden") !== null) return false;
  return true;
}

function primaries(root) {
  return root.querySelectorAll(".empty").filter(shown).map((empty) => ({ title: textOf(empty.querySelector(".empty-title, h2, h3, strong") || empty).slice(0, 80), actions: empty.querySelectorAll(".btn-primary, a.btn-primary") }));
}

test("an empty workspace: every page loads, says what is missing and offers one next step", async (t) => {
  const app = await boot(t, { firstRun: true });
  const { document } = app;
  await app.until(() => document.querySelector('input[name="name"]'), "the first-run setup", SERVER_WORK_WAIT_MS);
  for (const [name, value] of [["name", "Dana Admin"], ["email", "dana@example.com"], ["password", "correct horse battery"], ["confirm", "correct horse battery"], ["workspace_name", "Example Corp"]]) type(document.querySelector('input[name="' + name + '"]'), value);
  fire(document.querySelector("form"), "submit");
  (await app.until(() => findByText(document.body, "Start empty", "button"), "the demo data step")).click();
  await app.until(() => app.hash() === "#/" && app.main() && app.main().querySelector('[data-panel="getting_started"]'), "Home with the checklist");

  // Home: the checklist is the server's (GET /v1/home), nothing is ticked by the page.
  const home = JSON.parse(app.sent("GET", "/v1/home").at(-1).reply);
  const steps = home.getting_started.steps;
  const rows = app.main().querySelectorAll('[data-panel="getting_started"] li');
  assert.equal(rows.length, steps.length);
  steps.forEach((step, i) => assert.equal(rows[i].classList.contains("is-done"), Boolean(step.done), step.id + " is shown as the server has it"));
  assert.ok(steps.some((step) => !step.done), "an empty workspace has steps left");

  const problems = [];
  for (const [hash, leadsTo] of PAGES) {
    app.go(hash);
    await tick(30);
    await settle(app);
    const main = app.main();
    const failed = main.querySelectorAll(".error-panel").map((panel) => textOf(panel).slice(0, 160));
    const empties = primaries(main);
    const many = empties.filter((empty) => empty.actions.length > 1);
    const first = empties.length && empties[0].actions.length ? empties[0].actions[0] : null;
    const href = first ? first.getAttribute("href") || "" : "";
    if (SHOW) console.log(hash.padEnd(34), "| empty:", empties.map((e) => e.title + " [" + e.actions.map((a) => textOf(a) + (a.getAttribute("href") ? " -> " + a.getAttribute("href") : "")).join(" / ") + "]").join(" ; ") || "-", "| errors:", failed.join(" ; ") || "-");
    if (failed.length) problems.push(hash + " shows an error: " + failed[0]);
    if (many.length) problems.push(hash + " has an empty state with " + many[0].actions.length + " primary actions: " + many[0].title);
    if (leadsTo && !first) problems.push(hash + " has no primary action in its empty state");
    if (leadsTo && first && !leadsTo.test(href)) problems.push(hash + " leads to " + (href || "a button: " + textOf(first)) + ", expected " + leadsTo);
    const all = empties.reduce((sum, empty) => sum + empty.actions.length, 0);
    if (all > 1) problems.push(hash + " shows " + all + " primary actions in its empty states");
    const access = a11yProblems(document);
    if (access.length) problems.push(hash + " accessibility: " + access.slice(0, 2).join("; "));
  }
  assert.deepEqual(problems, []);
  assert.deepEqual(app.errors, []);
  const refused = app.server.requests.filter((r) => r.status >= 500);
  assert.deepEqual(refused.map((r) => r.method + " " + r.target + " " + r.status), [], "no page made the server fail");
});

test("the demo workspace: every page and one of each kind of detail page loads without an error", async (t) => {
  const app = await boot(t, { hash: "#/" });
  const { document } = app;
  await app.until(() => app.main() && app.main().querySelector("[data-panel]"), "Home");
  // Home's checklist follows the data: with the demo loaded the server has ticked its
  // steps, and the page shows them as the server has them (or hides a finished list).
  const home = JSON.parse(app.sent("GET", "/v1/home").at(-1).reply);
  const list = app.main().querySelector('[data-panel="getting_started"]');
  if (list) {
    const rows = list.querySelectorAll("li");
    home.getting_started.steps.forEach((step, i) => assert.equal(rows[i].classList.contains("is-done"), Boolean(step.done), step.id));
  } else assert.equal(home.getting_started.done, home.getting_started.total, "the list is hidden only when every step is done");

  const first = async (method, path) => {
    const sent = app.sent(method, path).filter((r) => r.status === 200).at(-1);
    return sent ? (JSON.parse(sent.reply).items || [])[0] : null;
  };
  const problems = [];
  const seen = [];
  // The lists whose first reading is a name or a title: that column takes the spare room.
  const FLEXIBLE = ["Alerts", "Cases", "Detection rules", "Connections", "Dashboards", "Entities", "Saved queries", "Playbooks", "Reports", "Users", "API keys", "Indexes", "Audit log"];
  const visit = async (hash) => {
    app.go(hash);
    await tick(30);
    await settle(app);
    // System health lists the parts that are unwell as panels: that is its content.
    const failed = hash === "#/settings/health" ? [] : app.main().querySelectorAll(".error-panel").map((panel) => textOf(panel).slice(0, 160));
    if (failed.length) problems.push(hash + " shows an error: " + failed[0]);
    const many = primaries(app.main()).filter((empty) => empty.actions.length > 1);
    if (many.length) problems.push(hash + " has an empty state with " + many[0].actions.length + " primary actions");
    const access = a11yProblems(document);
    if (access.length) problems.push(hash + " accessibility: " + access.slice(0, 2).join("; "));
    // No list is wider than its page at 1280 or at 1000 pixels. There is no layout
    // engine here, so each list says what it needs (its fixed columns plus the least
    // its flexible column may be, once the optional columns have left) and that is
    // compared with the room the page gives it: the window less the navigation rail,
    // the page's padding, a scrollbar and, in Settings, the section list.
    const settings = hash.startsWith("#/settings/");
    for (const [width, room] of [[1280, settings ? 767 : 999], [1000, settings ? 663 : 895]]) {
      for (const wrap of app.main().querySelectorAll(".table-wrap")) {
        if (typeof wrap.fit !== "function") continue;
        const label = wrap.querySelector("table").getAttribute("aria-label");
        const need = wrap.fit(room);
        if (need > room) problems.push(hash + " at " + width + "px: the list '" + label + "' needs " + need + "px of " + room);
        if (FLEXIBLE.includes(label) && !need) problems.push(hash + ": the list '" + label + "' has no flexible column");
        wrap.fit(0);
      }
    }
    for (const cut of app.main().querySelectorAll("th .truncate")) {
      if (/^(Select|Sel)/.test(textOf(cut))) problems.push(hash + ": a checkbox column has a header that can be cut: " + textOf(cut));
    }
    seen.push(...app.main().querySelectorAll(".table-wrap table").map((table) => table.getAttribute("aria-label")));
  };
  for (const [hash] of PAGES) await visit(hash);
  // One of each kind of detail page, with ids the list pages were just given.
  const details = [
    ["/v1/alerts", (item) => "#/alerts/" + item.id],
    ["/v1/cases", (item) => "#/alerts/cases/" + item.id],
    ["/v1/rules", (item) => "#/detections/" + encodeURIComponent(item.id)],
    ["/v1/connections", (item) => "#/connections/" + item.id],
    ["/v1/dashboards", (item) => "#/dashboards/" + item.id],
    ["/v1/compliance/packs", (item) => "#/dashboards/compliance/" + item.id],
    ["/v1/playbooks", (item) => "#/alerts/playbooks/" + item.id],
    ["/v1/roles", (item) => "#/settings/roles/" + item.id],
  ];
  for (const [path, to] of details) {
    const item = await first("GET", path);
    if (item) await visit(to(item));
    else if (SHOW) console.log("no item for", path);
  }
  assert.deepEqual(problems, []);
  assert.deepEqual(app.errors, []);
  assert.deepEqual(app.server.requests.filter((r) => r.status >= 500).map((r) => r.method + " " + r.target + " " + r.status), [], "no page made the server fail");
  // The routes refuse a field they do not know with 400: no page sends one.
  assert.deepEqual(app.server.requests.filter((r) => r.status === 400).map((r) => r.method + " " + r.target), [], "no page sent the server something it refuses");
  for (const label of ["Alerts", "Detection rules", "Connections", "Cases", "Dashboards", "Entities"]) assert.ok(seen.includes(label), "the walk measured the list '" + label + "'");
});
