// pages/dashboards: a number, a table, a trend line or a list of choices that is made
// from a part of the data says so on the page. The panels are drawn from what the
// server's own dashboard runner answers (src/trailgrep/dashboards/runner.py), asked
// here for 3,000 matching events where a panel reads 2,000.
//
// Run from the tree: node --test tests/web/web_pages_dashboards_cut.test.mjs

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

// Each panel exactly as the runner answers it. `scan` holds every query to that many
// events read, as the server's `query_max_scan` does.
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
def app_with(events, scan=None):
    app = FakeApp(now=lambda: float(NOW))
    app.engine.add("main", events)
    if scan is not None:
        plain = app.query
        def limited(caller, text, **options):
            options["max_scan"] = scan
            return plain(caller, text, **options)
        app.query = limited
    return app
def run(app, panels, variables=(), start="-1h"):
    request = Request.build("POST", "/v1/dashboards/x/run")
    request.principal = Principal.system()
    request.access = AllowAll(request.principal)
    body = model.clean({"name": "Cut", "range": {"start": start, "end": "now"},
                        "variables": list(variables), "panels": panels})
    return Runner(app, cache_seconds=0).run(request, body)
messages = [{"_time": stamp(NOW - 1 - n), "_id": "e%05d" % n, "_type": "t",
             "msg": "hello world %d" % n, "host": "host-%02d" % (n % 60),
             "outcome": "ok" if n % 2 else "failed"} for n in range(3000)]
minutes = [{"_time": stamp(NOW - 60 - 60 * n), "_id": "m%05d" % n, "_type": "t"}
           for n in range(6000)]
hosts = [{"_time": stamp(NOW - 1 - n), "_id": "v%04d" % n, "_type": "t", "host": "host-%04d" % n}
         for n in range(600)]
whole = run(app_with(messages), [
    {"title": "Messages", "query": "msg=*ell*", "chart": "stat"},
    {"title": "Counted", "query": "_type=t", "chart": "table", "options": {"rows": 5000}},
    {"title": "Uncounted", "query": "msg=*ell*", "chart": "table", "options": {"rows": 5000}},
    {"title": "Grid", "query": "_type=t | stats count() by host, outcome", "chart": "heatmap"},
])["panels"]
stopped = run(app_with(messages, scan=1000),
              [{"title": "Messages", "query": "msg=*ell*", "chart": "stat"}])["panels"]
trend = run(app_with(minutes), [{"title": "Per minute", "chart": "stat",
                                 "query": "_type=t | timechart span=1m count()"}],
            start="-5d")["panels"]
choices = run(app_with(hosts), [{"query": "_type=t host=$host | count", "chart": "stat"}],
              [{"name": "host", "type": "query",
                "query": "_type=t | stats count() by host | fields host"}])["variables"]
print(json.dumps({"tile": whole[0], "counted": whole[1], "uncounted": whole[2],
                  "grid": whole[3], "stopped": stopped[0], "trend": trend[0],
                  "choices": choices[0]}))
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

const marksOf = (el) => el.querySelectorAll(".truth-mark").map((n) => textOf(n));

test("a tile over 3,000 matching events of which a panel reads 2,000 shows 3,000", async () => {
  const panel = SERVED.tile;
  assert.equal(panel.status, "ok");
  assert.equal(panel.data.value, 3000);
  const el = await card(panel);
  assert.equal(textOf(el.querySelector(".stat-value")), "3,000");
  // the number is whole: nothing beside it says that more exist
  assert.ok(!marksOf(el).includes("More results exist") && !marksOf(el).includes("Partial"), JSON.stringify(marksOf(el)));
  assert.equal(el.querySelector(".stat-hint"), null);
});

test("a tile whose count stopped at the scan limit says that it is a lower bound", async () => {
  const panel = SERVED.stopped;
  assert.equal(panel.partial, true);
  assert.equal(panel.data.at_least, true);
  const el = await card(panel);
  assert.equal(textOf(el.querySelector(".stat-value")), "1,000+");
  assert.match(textOf(el.querySelector(".stat-hint")), /^At least/);
  assert.ok(marksOf(el).includes("Partial"), JSON.stringify(marksOf(el)));
  assert.match(textOf(el.querySelector(".truth")), /scan limit/);
});

test("a tile without the server's count never shows the events read as the number", async () => {
  // What an older server answers, or a shape nobody could ask the count of.
  const el = await card({ id: "p", title: "Messages", status: "ok", data: { kind: "stat", value: 2000, label: "events", unit: null, sparkline: null, at_least: true }, meta: { partial: false, notes: [] } });
  assert.equal(textOf(el.querySelector(".stat-value")), "2,000+");
  assert.ok(marksOf(el).includes("More results exist"));
});

test("a table of events cut at what a panel reads says how many there are", async () => {
  const counted = await card(SERVED.counted);
  assert.equal(SERVED.counted.data.rows.length, 2000);
  assert.equal(textOf(counted.querySelector("[data-cut]")), "Showing the first 2,000 of 3,000 rows.");
  assert.ok(marksOf(counted).includes("More results exist"));
  // the engine could not count the matches of this filter: no total is made up
  const uncounted = await card(SERVED.uncounted);
  assert.equal(textOf(uncounted.querySelector("[data-cut]")), "Showing the first 2,000 rows. More match; how many is not known.");
  assert.ok(marksOf(uncounted).includes("More results exist"));
});

test("the words under a cut table follow what the server says of the total", () => {
  const rows = [[1], [2]];
  assert.equal(panels.tableCutText({ rows, total_rows: 2, truncated: false }), null);
  assert.equal(panels.tableCutText({ rows, total_rows: 8, truncated: true }), "Showing the first 2 of 8 rows.");
  assert.equal(panels.tableCutText({ rows, total_rows: 8, truncated: true, at_least: true }), "Showing the first 2 of at least 8 rows.");
  assert.equal(panels.tableCutText({ rows, total_rows: 2, truncated: true, at_least: true }), "Showing the first 2 rows. More match; how many is not known.");
  assert.equal(panels.tableCutText(null), null);
});

test("a trend line that holds a part of the buckets says which, beside the whole number", async () => {
  const panel = SERVED.trend;
  assert.equal(panel.data.value, 6000);
  assert.deepEqual(panel.data.sparkline_cut, { kept: 5000, of: 6000 });
  const el = await card(panel);
  assert.equal(textOf(el.querySelector(".stat-value")), "6,000");
  assert.equal(textOf(el.querySelector(".stat-hint")), "Trend: the last 5,000 of 6,000 points");
});

test("a number that is the first of several rows says so", async () => {
  const el = await card({ id: "p", title: "Top host", status: "ok", data: { kind: "stat", value: 12, label: "count", unit: null, sparkline: null, total_rows: 40 }, meta: { partial: false, notes: [] } });
  assert.equal(textOf(el.querySelector(".stat-value")), "12");
  assert.equal(textOf(el.querySelector(".stat-hint")), "The first of 40 rows");
  const one = await card({ id: "p", title: "Events", status: "ok", data: { kind: "stat", value: 12, label: "count", unit: null, sparkline: null }, meta: { partial: false, notes: [] } });
  assert.equal(one.querySelector(".stat-hint"), null);
});

test("a heat map that leaves columns out carries the mark", async () => {
  assert.equal(SERVED.grid.data.x.length, 50);
  assert.equal(SERVED.grid.data.truncated, true);
  const el = await card(SERVED.grid);
  assert.ok(marksOf(el).includes("More results exist"), JSON.stringify(marksOf(el)));
});

test("choices that are a part of the values say so beside the list", async () => {
  const served = SERVED.choices;
  assert.equal(served.options.length, 500);
  assert.equal(view.variableCutText(served), "The first 500 of 600 values are listed.");
  assert.equal(view.variableCutText(Object.assign({}, served, { truncated: false, partial: true })), "The query of this list was stopped by a limit, so values may be missing.");
  assert.equal(view.variableCutText(Object.assign({}, served, { partial: true })), "The first 500 of 600 values are listed. The query of this list was stopped by a limit, so values may be missing.");
  assert.equal(view.variableCutText(Object.assign({}, served, { truncated: false })), null);
  assert.equal(view.variableCutText(null), null);
  // on the page: the note sits with the control it is about
  const dash = payload("dashboards", "dashboard");
  const answer = Object.assign({}, payload("dashboards", "run"), { variables: [served] });
  const { el } = await mount(document, view, { path: "/dashboards/" + dash.id, params: { id: dash.id }, role: "analyst", api: { getDashboard: async () => dash, runDashboard: async () => answer } });
  await tick(10);
  const picker = el.querySelector('select[name="var.host"]');
  assert.ok(picker, "the choices are a list");
  const note = picker.closest(".dashboards-var").querySelector("[data-cut]");
  assert.equal(textOf(note), "The first 500 of 600 values are listed.");
  // a whole list has no note and no wrapper
  const whole = Object.assign({}, answer, { variables: [Object.assign({}, served, { truncated: false, options: served.options.slice(0, 3) })] });
  const second = await mount(document, view, { path: "/dashboards/" + dash.id, params: { id: dash.id }, role: "analyst", api: { getDashboard: async () => dash, runDashboard: async () => whole } });
  await tick(10);
  assert.ok(second.el.querySelector('select[name="var.host"]'));
  assert.equal(second.el.querySelector("[data-cut]"), null);
});
