// pages/dashboards: a panel draws every row the server sent, and prints what the
// server says of the drawing: the rows it could not place, the one series a number
// shows, why a chart is shown as a table. A variable whose list could not be made says
// so beside its box. The panels are drawn from what the server's own dashboard runner
// answers (src/trailgrep/dashboards/runner.py).
//
// Run from the tree: node --test tests/web/web_pages_dashboards_every_row.test.mjs

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { installDom, textOf, tick } from "./fakedom.mjs";
import { ROOT, WEB, makeCtx } from "./helpers.mjs";
import { payload, me, mount, reset } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const panels = await import(join(WEB, "pages", "dashboards", "panels.js"));
const view = await import(join(WEB, "pages", "dashboards", "view.js"));

// 15 events of two hosts in three buckets of ten minutes, and 300 events of 25 slots,
// 12 hosts and 12 countries for the panels that have many rows.
const SERVER = `
import calendar, json, sys, time
sys.path.insert(0, "src")
from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.dashboards import model
from trailgrep.dashboards.runner import Runner
NOW = calendar.timegm((2026, 12, 21, 12, 0, 0))
def stamp(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))
def run(events, panels, variables=()):
    app = FakeApp(now=lambda: float(NOW))
    app.engine.add("main", events)
    request = Request.build("POST", "/v1/dashboards/x/run")
    request.principal = Principal.system()
    request.access = AllowAll(request.principal)
    body = model.clean({"name": "Rows", "range": {"start": "-1h", "end": "now"},
                        "variables": list(variables),
                        "panels": [dict(panel, title=name) for name, panel in panels]})
    out = Runner(app, cache_seconds=0).run(request, body)
    return {panel["title"]: panel for panel in out["panels"]}, out["variables"]
few = []
for host, outcome, user, count in [("a", "ok", "ada", 3), ("a", "failed", "ada", 2),
                                   ("a", "failed", "bob", 4), ("b", "ok", "bob", 1),
                                   ("b", "failed", "cy", 5)]:
    for _ in range(count):
        n = len(few)
        event = {"_time": stamp(NOW - 60 - n * 100), "_id": "e%02d" % n, "_type": "t",
                 "host": host, "outcome": outcome, "user": user, "n": n}
        country = "DE" if n == 13 else ["US", "de", "", None][n % 4]
        if country is not None:
            event["country"] = country
        few.append(event)
CODES = ["US", "DE", "FR", "GB", "NL", "SE", "NO", "FI", "DK", "ES", "IT", "PT"]
many = [{"_time": stamp(NOW - 60 - n * 10), "_id": "w%03d" % n, "_type": "t",
         "host": "h%02d" % (n % 12), "slot": "s%02d" % (n % 25), "country": CODES[n % 12]}
        for n in range(300)]
TIME = "_type=t | timechart span=10m "
small, variables = run(few, [
    ("bars", {"query": "_type=t | stats count() by host, outcome", "chart": "bar",
              "options": {"x": "host"}}),
    ("heat", {"query": "_type=t | stats count() by host, outcome, user", "chart": "heatmap"}),
    ("one", {"query": TIME + "avg(n) as mean by host", "chart": "stat"}),
    ("trend", {"query": TIME + "count() by host", "chart": "stat"}),
    ("map", {"query": "_type=t | stats count() by country", "chart": "map-table"}),
    ("untimed", {"query": TIME + 'count() | eval _time=if(count > 3, "soon", _time)',
                 "chart": "line"}),
    ("notime", {"query": TIME + 'count() | eval _time=strftime(_time, "%d %b %H:%M")',
                "chart": "line"}),
    ("clash", {"query": "_type=t | stats avg(n) as mean by host, outcome | fields host, mean",
               "chart": "bar"}),
], [{"name": "bad", "type": "query", "query": "_type=t | wher x"},
    {"name": "none", "type": "query", "query": "_type=absent | stats count() by host | fields host"},
    {"name": "typed", "type": "text"}])
wide, _ = run(many, [
    ("countries", {"query": "_type=t | stats count() by country", "chart": "map-table"}),
    ("shares", {"query": "_type=t | stats count() by host", "chart": "pie", "options": {"limit": 12}}),
    ("ranked", {"query": "_type=t | stats count() by slot", "chart": "bar", "options": {"limit": 25}}),
    ("lines", {"query": TIME + "count() by host", "chart": "line"}),
])
print(json.dumps({"small": small, "wide": wide, "variables": variables}))
`;

const ran = spawnSync("/usr/bin/python3", ["-B", "-c", SERVER], { cwd: ROOT, encoding: "utf8", maxBuffer: 256 * 1024 * 1024, env: Object.assign({}, process.env, { PYTHONDONTWRITEBYTECODE: "1" }) });
assert.equal(ran.status, 0, ran.stderr);
const SERVED = JSON.parse(ran.stdout);

async function card(panel) {
  const ctx = await makeCtx({ path: "/dashboards/d1", me: me("admin"), api: {} });
  reset(document);
  const el = panels.panelCard(ctx, panel, { place: false });
  document.getElementById("app").appendChild(el);
  return el;
}

const texts = (el, selector) => el.querySelectorAll(selector).map((n) => textOf(n));
const noteOf = (el) => {
  const found = el.querySelector("[data-note]");
  return found ? textOf(found) : null;
};

test("bars named by one of two grouping fields draw the other as series", async () => {
  const panel = SERVED.small.bars;
  assert.deepEqual(panel.data.series, [{ name: "failed", values: [6, 5] }, { name: "ok", values: [3, 1] }]);
  const el = await card(panel);
  assert.deepEqual(texts(el, ".legend-item"), ["failed", "ok"]);
  assert.equal(noteOf(el), null);
});

test("a heat map with a third grouping field has a row for every combination", async () => {
  const panel = SERVED.small.heat;
  assert.equal(panel.data.cells.length, 5);
  const el = await card(panel);
  assert.match(el.querySelector(".heat").getAttribute("aria-label"), /5 rows by 2 columns/);
});

test("a number that shows one of several series says which", async () => {
  const panel = SERVED.small.one;
  assert.deepEqual(panel.data.shown_series, { name: "a", of: 2 });
  const el = await card(panel);
  assert.equal(textOf(el.querySelector(".stat-label")), "a: mean");
  assert.equal(textOf(el.querySelector(".stat-value")), "2.5");
  assert.match(noteOf(el), /^This number is the series a, one of 2 in the result/);
});

test("the trend line of a number is drawn, one point for a bucket", async () => {
  const panel = SERVED.small.trend;
  assert.deepEqual(panel.data.sparkline.map((point) => point.v), [3, 6, 6]);
  const el = await card(panel);
  assert.equal(textOf(el.querySelector(".stat-value")), "15");
  const line = el.querySelector(".stat-spark .line");
  assert.ok(line && line.getAttribute("d"), "the line has a path");
  assert.equal(noteOf(el), null);
});

test("events without a country are a row of the list by country", async () => {
  const panel = SERVED.small.map;
  assert.equal(panel.data.total, 12);
  const el = await card(panel);
  assert.deepEqual(texts(el, ".topn-label"), ["Unknown", "DE", "US"]);
  assert.deepEqual(texts(el, ".topn-value"), ["4", "4", "4"]);
});

test("rows without a time that can be read are counted beside the chart", async () => {
  const panel = SERVED.small.untimed;
  assert.equal(panel.data.untimed_rows, 2);
  const el = await card(panel);
  assert.equal(noteOf(el), "2 rows of the result have no time that can be read and are not drawn.");
  assert.ok(texts(el, ".truth-mark").includes("More results exist"));
});

test("a result with no time that can be read is a table that says why, not an empty chart", async () => {
  const panel = SERVED.small.notime;
  assert.equal(panel.data.kind, "table");
  const el = await card(panel);
  assert.ok(!textOf(el).includes("No data in this time range"), textOf(el));
  assert.ok(el.querySelector(".dashboards-table"), "the rows are shown");
  assert.ok(textOf(el).includes("21 Dec 11:30"), "a time that is no instant is shown as written");
  assert.equal(noteOf(el), "No row of this result has a time that can be read, so it cannot be drawn over time. The result is shown as a table.");
});

test("a chart that cannot be drawn is a table with the reason under it", async () => {
  const panel = SERVED.small.clash;
  assert.equal(panel.data.kind, "table");
  const el = await card(panel);
  assert.ok(el.querySelector(".dashboards-table"));
  assert.match(noteOf(el), /fall on the same bar, and their values of `mean` cannot be made into one/);
  // nothing to draw and a reason: the reason, not "matched nothing"
  const empty = await card({ id: "p", title: "Empty", status: "ok", data: { kind: "table", columns: [], rows: [], total_rows: 0, truncated: false, note: "This query returns events, not a table." }, meta: {} });
  assert.equal(textOf(empty.querySelector(".empty-title")), "Nothing to draw");
  assert.equal(textOf(empty.querySelector(".empty-body")), "This query returns events, not a table.");
  // an error says its own reason and no note
  const failed = await card({ id: "p", title: "Failed", status: "error", error: { message: "no" }, data: { kind: "table", rows: [], note: "left over" } });
  assert.equal(noteOf(failed), null);
});

test("every row, slice, bar and line the server sent is drawn", async () => {
  const wide = SERVED.wide;
  assert.equal(wide.countries.data.rows.length, 12);
  assert.equal((await card(wide.countries)).querySelectorAll(".topn-row").length, 12);
  assert.equal(wide.shares.data.slices.length, 12);
  assert.equal((await card(wide.shares)).querySelectorAll(".topn-row").length, 12);
  assert.equal(wide.ranked.data.categories.length, 25);
  assert.equal((await card(wide.ranked)).querySelectorAll(".topn-row").length, 25);
  // ten series and "Other": eleven lines, not the first eight
  assert.equal(wide.lines.data.series.length, 11);
  const lines = await card(wide.lines);
  assert.equal(lines.querySelectorAll(".legend-item").length, 11);
  assert.equal(texts(lines, ".legend-item")[10], "Other");
});

test("a variable whose list could not be made says so beside its box", async () => {
  const [bad, none, typed] = SERVED.variables;
  assert.equal(bad.error.code, "invalid_query");
  assert.ok(view.variableProblemText(bad).startsWith("The choices could not be listed. " + bad.error.message));
  assert.equal(view.variableProblemText(none), "The query of this list returned no values in this time range. Type a value, or widen the time range.");
  assert.equal(view.variableProblemText(typed), null);
  assert.equal(view.variableProblemText(null), null);
  const dash = payload("dashboards", "dashboard");
  const answer = Object.assign({}, payload("dashboards", "run"), { variables: [bad, none, typed] });
  const { el } = await mount(document, view, { path: "/dashboards/" + dash.id, params: { id: dash.id }, role: "analyst", api: { getDashboard: async () => dash, runDashboard: async () => answer } });
  await tick(10);
  const box = el.querySelector('input[name="var.bad"]');
  assert.ok(box, "a value can still be typed");
  const problem = box.closest(".dashboards-var").querySelector('[data-problem="error"]');
  assert.ok(textOf(problem).includes(bad.error.message), textOf(problem));
  assert.equal(problem.getAttribute("role"), "alert");
  const empty = el.querySelector('input[name="var.none"]').closest(".dashboards-var").querySelector('[data-problem="empty"]');
  assert.match(textOf(empty), /returned no values/);
  // a text variable is a box with nothing to say
  assert.equal(el.querySelector('input[name="var.typed"]').closest(".dashboards-var"), null);
});
