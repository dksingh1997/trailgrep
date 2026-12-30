// pages/dashboards: a panel of shares shows a share only of what adds up to a whole.
// Averages by country have no total, so the page shows them as the table they are and
// prints the reason; it does not print "50 %" beside each. A sum of zero is a row of
// the list, a sum below zero is no part of a whole, and a row without a number is
// counted beside the list. The panels are drawn from what the server's own dashboard
// runner answers (src/trailgrep/dashboards/runner.py).
//
// Run from the tree: node --test tests/web/web_pages_dashboards_parts.test.mjs

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { installDom, textOf } from "./fakedom.mjs";
import { ROOT, WEB, makeCtx } from "./helpers.mjs";
import { me, reset } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const panels = await import(join(WEB, "pages", "dashboards", "panels.js"));

// Seven events of three countries: DE has 3 events and 60 bytes, FR 2 and 0, US 2 and
// 40. `delta` sums to -3 for US, and no event of FR has `maybe`.
const SERVER = `
import calendar, json, sys, time
sys.path.insert(0, "src")
from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.dashboards import model
from trailgrep.dashboards.runner import Runner
NOW = calendar.timegm((2026, 12, 21, 12, 0, 0))
events = []
for minutes, country, host, size, delta, maybe in [
        (5, "US", "a", 10, 5, 1), (6, "US", "b", 30, -8, 2), (7, "DE", "a", 5, 1, 3),
        (15, "DE", "a", 15, 2, 4), (16, "DE", "b", 40, 3, 5), (17, "FR", "b", 0, 0, None),
        (25, "FR", "b", 0, 0, None)]:
    event = {"_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - minutes * 60)),
             "_id": "e%d" % len(events), "_type": "t", "country": country, "host": host,
             "bytes": size, "delta": delta}
    if maybe is not None:
        event["maybe"] = maybe
    events.append(event)
app = FakeApp(now=lambda: float(NOW))
app.engine.add("main", events)
request = Request.build("POST", "/v1/dashboards/x/run")
request.principal = Principal.system()
request.access = AllowAll(request.principal)
BY = " by country"
asked = [
    ("counts", "map-table", "stats count()" + BY),
    ("meanpie", "pie", "stats avg(bytes) as mean" + BY),
    ("meanmap", "map-table", "stats avg(bytes) as mean" + BY),
    ("zero", "pie", "stats sum(bytes) as b" + BY),
    ("below", "pie", "stats sum(delta) as d" + BY),
    ("blank", "pie", "stats sum(maybe) as m" + BY),
    ("blankmap", "map-table", "stats sum(maybe) as m" + BY),
]
body = model.clean({"name": "Parts", "range": {"start": "-1h", "end": "now"},
                    "panels": [{"title": name, "chart": chart, "query": "_type=t | " + query}
                               for name, chart, query in asked]})
out = Runner(app, cache_seconds=0).run(request, body)
print(json.dumps({panel["title"]: panel for panel in out["panels"]}))
`;

const ran = spawnSync("/usr/bin/python3", ["-B", "-c", SERVER], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, env: Object.assign({}, process.env, { PYTHONDONTWRITEBYTECODE: "1" }) });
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

test("counts by country are listed with a share each", async () => {
  const panel = SERVED.counts;
  assert.equal(panel.data.kind, "map-table");
  const el = await card(panel);
  assert.deepEqual(texts(el, ".topn-label"), ["DE", "FR", "US"]);
  assert.deepEqual(texts(el, ".topn-value"), ["3", "2", "2"]);
  assert.equal(el.querySelectorAll(".topn-hint").length, 3);
  assert.equal(noteOf(el), null);
});

for (const [name, starts] of [["meanpie", "A pie chart shows the parts of a whole"], ["meanmap", "A map table shows the parts of a whole"]]) {
  test("averages by country are a table with the reason, and no share is printed: " + name, async () => {
    const panel = SERVED[name];
    assert.equal(panel.data.kind, "table");
    assert.deepEqual(panel.data.rows, [["DE", 20], ["FR", 0], ["US", 20]]);
    const el = await card(panel);
    assert.ok(el.querySelector(".dashboards-table"), "the rows are shown as a table");
    assert.equal(el.querySelectorAll(".topn-row").length, 0);
    assert.equal(el.querySelectorAll(".topn-hint").length, 0);
    assert.ok(!textOf(el).includes("%"), textOf(el));
    assert.ok(noteOf(el).startsWith(starts + ", and `mean` is not a count or a sum"), noteOf(el));
  });
}

test("a sum of zero is a row of the shares", async () => {
  const panel = SERVED.zero;
  assert.equal(panel.data.total, 100);
  const el = await card(panel);
  assert.deepEqual(texts(el, ".topn-label"), ["DE", "US", "FR"]);
  assert.deepEqual(texts(el, ".topn-value"), ["60", "40", "0"]);
  assert.equal(noteOf(el), null);
});

test("a sum below zero is shown as it is, not left out of a pie of the rest", async () => {
  const panel = SERVED.below;
  assert.equal(panel.data.kind, "table");
  const el = await card(panel);
  assert.ok(el.querySelector(".dashboards-table"));
  assert.ok(textOf(el).includes("-3"), textOf(el));
  assert.match(noteOf(el), /`d` has a value below zero/);
});

for (const name of ["blank", "blankmap"]) {
  test("a row without a number is counted beside the list: " + name, async () => {
    const panel = SERVED[name];
    assert.equal(panel.data.truncated, true);
    const el = await card(panel);
    assert.deepEqual(texts(el, ".topn-label"), ["DE", "US"]);
    assert.equal(noteOf(el), "1 row of the result has no number in `m` and is not shown.");
    assert.ok(texts(el, ".truth-mark").includes("More results exist"));
  });
}
