"""A panel never gives a part of its result as the whole of it.

A panel reads at most 2,000 events, a shape draws at most 5,000 rows, a heat map has a
limit of columns and a variable lists at most 500 choices. Each test here goes past one
of these, or stops the query at the scan limit, and checks that the number is made from
everything or that the answer says what it leaves out."""

import pytest

from trailgrep.api import Router
from trailgrep.api.http import Request
from trailgrep.api.routes import dashboards as routes
from trailgrep.api.testing import AllowAll, FakeApp, call
from trailgrep.auth import Principal
from trailgrep.dashboards import model
from trailgrep.dashboards import service as dashboard_service
from trailgrep.dashboards.runner import PANEL_ROWS, VARIABLE_OPTIONS, Runner
from trailgrep.dashboards.shape import MAX_ROWS, shape
from trailgrep.query import parse
from trailgrep.store import timestamp

NOW = 1797854400         # 2026-12-21T12:00:00Z


def stamp(epoch):
    return timestamp(epoch)[:19] + "Z"


def request():
    found = Request.build("POST", "/v1/dashboards/x/run")
    found.principal = Principal.system()
    found.access = AllowAll(found.principal)
    return found


def board(panels, variables=None, start="-1h"):
    return model.clean({"name": "Cut", "panels": panels, "variables": variables or [],
                        "range": {"start": start, "end": "now"}})


def app_with(events):
    app = FakeApp(now=lambda: float(NOW))
    app.engine.add("main", events)
    return app


_KEPT = {}


def kept(name, events):
    """One app over these events for every test that only reads it."""
    if name not in _KEPT:
        _KEPT[name] = app_with(events())
    return _KEPT[name]


class Held(object):
    """An app whose queries go through `through`, or are held to `max_scan` and `limit`
    as the server's settings (`query_max_scan`, `query_max_limit`) hold the queries of a
    caller. `asked` lists the texts of the queries that ran. The app behind it is not
    changed, so tests share it."""

    def __init__(self, app, through=None, **forced):
        self.app, self.through, self.forced, self.asked = app, through, forced, []

    def __getattr__(self, name):
        return getattr(self.app, name)

    def query(self, caller, text, **options):
        self.asked.append(text)
        if "max_scan" in self.forced:
            options["max_scan"] = self.forced["max_scan"]
        if "limit" in self.forced:
            options["limit"] = min(options.get("limit", 100), self.forced["limit"])
        if self.through is not None:
            return self.through(self.app.query, caller, text, **options)
        return self.app.query(caller, text, **options)


def run_one(app, query, chart, options=None, start="-1h"):
    panel = {"query": query, "chart": chart}
    if options:
        panel["options"] = options
    out = Runner(app, cache_seconds=0).run(request(), board([panel], start=start))
    assert out["errors"] == 0, out["panels"][0]["error"]
    return out["panels"][0]


def three_thousand():
    """3,000 events in the last hour: `hello` in every `msg`, `n` from 0 to 2,999."""
    return [{"_time": stamp(NOW - 1 - number), "_id": "e%05d" % number, "_type": "t",
             "msg": "hello world %d" % number, "n": number} for number in range(3000)]


def messages():
    return kept("messages", three_thousand)


# --------------------------------------------------------------------------- one number


def test_a_number_over_events_is_the_count_of_the_events_that_match():
    """3,000 events match and the panel reads 2,000. `msg=*ell*` is checked row by row,
    so the query cannot say how many match: the number is asked of the query itself."""
    app = Held(messages())
    counted = run_one(app, "_type=t", "stat")
    assert counted["data"] == {"kind": "stat", "value": 3000, "label": "events",
                               "unit": None, "sparkline": None}
    assert app.asked == ["_type=t"]                 # the engine counted: one query
    del app.asked[:]
    panel = run_one(app, "msg=*ell*", "stat")
    assert panel["data"] == {"kind": "stat", "value": 3000, "label": "events",
                             "unit": None, "sparkline": None}
    assert app.asked == ["msg=*ell*", "msg=*ell* | count"]
    # the number is whole, so nothing beside it says that more exist
    assert panel["partial"] is False and panel["meta"]["more"] is False
    assert panel["meta"]["partial"] is False
    # "Open in Search" still opens the events, not the count
    assert panel["resolved_query"] == "msg=*ell*" and panel["query"] == "msg=*ell*"


@pytest.mark.parametrize("query,events", [
    ("_type=t | where n < 100", 100),       # a later stage took events away
    ("_type=t | head 10", 10),              # the query asks for ten
    ("_type=t | head 5000", 3000),          # more than a panel reads
    ("_type=t | sort msg", 3000),
    ("_type=t | dedup _type", 1),
    ("msg=*ell* | where n >= 2500", 500),
    ("_type=t n<100", 100),
    ("_type=none", 0),
])
def test_a_number_over_events_counts_what_the_query_returns(query, events):
    """`meta.matched` is what the filter matched, before a later stage: 3,000 for a
    query that returns 100 events. The number is the events the query returns."""
    panel = run_one(messages(), query, "stat")
    assert panel["data"]["value"] == events, panel["meta"]
    assert "at_least" not in panel["data"] and panel["partial"] is False


def test_a_number_that_stopped_at_the_scan_limit_says_that_it_is_a_lower_bound():
    """With a scan limit of 1,000 not even the count reads every event. The number is
    then what was counted, and the panel says `partial` with the query's own note."""
    app = Held(messages(), max_scan=1000)
    panel = run_one(app, "msg=*ell*", "stat")
    assert panel["data"]["value"] == 1000 and panel["data"]["at_least"] is True
    assert panel["partial"] is True and panel["meta"]["partial"] is True
    assert panel["meta"]["more"] is True
    assert any("scan limit" in note for note in panel["notes"]), panel["notes"]
    # the same for a query with a stage after the filter
    staged = run_one(app, "msg=*ell* | where n < 5000", "stat")
    assert staged["data"]["at_least"] is True and staged["partial"] is True


def test_a_number_under_a_lower_limit_of_events_is_still_the_count():
    """A caller's `query_max_limit` may be below what a panel asks for. The events
    are cut there, and the number is the count all the same."""
    app = Held(messages(), limit=50)
    assert run_one(app, "msg=*ell*", "stat")["data"]["value"] == 3000
    assert run_one(app, "_type=t | where n < 100", "stat")["data"]["value"] == 100
    table = run_one(app, "_type=t", "table", {"rows": 5000})
    assert len(table["data"]["rows"]) == 50 and table["data"]["total_rows"] == 3000
    assert table["data"]["truncated"] is True and table["meta"]["more"] is True


def test_the_count_is_kept_in_the_cache_like_any_panel_query():
    app = Held(messages())
    runner = Runner(app, cache_seconds=30)
    body = board([{"query": "msg=*ell*", "chart": "stat"}])
    first = runner.run(request(), body)["panels"][0]
    second = runner.run(request(), body)["panels"][0]
    assert first["data"]["value"] == second["data"]["value"] == 3000
    assert first["cached"] is False and second["cached"] is True
    assert app.asked == ["msg=*ell*", "msg=*ell* | count"]


@pytest.mark.parametrize("matching,queries", [(PANEL_ROWS, 1), (PANEL_ROWS + 1, 2)])
def test_exactly_what_a_panel_reads_is_whole_and_one_more_is_counted(matching, queries):
    """As many matching events as a panel reads: every one is there, and nothing is
    asked twice. One more, and the number is the count."""
    app = Held(app_with(three_thousand()[:matching]))
    panel = run_one(app, "msg=*ell*", "stat")
    assert panel["data"]["value"] == matching and "at_least" not in panel["data"]
    assert len(app.asked) == queries
    table = run_one(app, "msg=*ell*", "table", {"rows": 5000})["data"]
    assert len(table["rows"]) == PANEL_ROWS
    assert table["truncated"] is (matching > PANEL_ROWS)


def test_a_count_that_fails_is_an_error_on_the_panel_and_no_number():
    """The events were read and the count of them fails: the panel says why. It does
    not fall back to the events it read."""
    def failing(query, caller, text, **options):
        if text.endswith("| count"):
            raise RuntimeError("the engine went away")
        return query(caller, text, **options)

    out = Runner(Held(messages(), failing), cache_seconds=0).run(
        request(), board([{"query": "msg=*ell*", "chart": "stat"},
                          {"query": "_type=t", "chart": "stat"}]))
    broken, sound = out["panels"]
    assert broken["status"] == "error" and broken["data"] is None
    assert broken["error"]["code"] == "internal_error"
    assert sound["status"] == "ok" and sound["data"]["value"] == 3000
    assert out["errors"] == 1


def test_a_count_that_is_no_number_leaves_the_lower_bound_and_its_mark():
    def odd(query, caller, text, **options):
        if text.endswith("| count"):
            text = text[:-len("| count")] + "| stats count() by _type, msg"
        return query(caller, text, **options)

    panel = run_one(Held(messages(), odd), "msg=*ell*", "stat")
    assert panel["data"]["value"] == PANEL_ROWS and panel["data"]["at_least"] is True
    assert panel["meta"]["more"] is True            # of the events that were read


def test_the_routes_and_a_report_over_the_dashboard_say_the_same():
    """`POST /v1/dashboards/{id}/run`, the preview of an unsaved dashboard and a report
    with the dashboard as a section all go through the one runner."""
    from trailgrep.reports.runner import Runner as ReportRunner
    app = app_with(three_thousand())
    app.services["dashboards"] = dashboard_service.create(app)
    router = Router()
    routes.register(router)
    body = {"name": "Cut", "range": {"start": "-1h", "end": "now"}, "panels": [
        {"title": "Messages", "chart": "stat", "query": "msg=*ell*"},
        {"title": "Few", "chart": "stat", "query": "_type=t | where n < 100"},
        {"title": "Rows", "chart": "table", "query": "msg=*ell*", "options": {"rows": 5000}},
        {"title": "Counted", "chart": "table", "query": "_type=t", "options": {"rows": 5000}}]}
    made = call(app, router, "POST", "/v1/dashboards", body)
    assert made.status == 201, made.json_body()
    ran = call(app, router, "POST", "/v1/dashboards/%s/run" % made.json_body()["id"], {})
    seen = call(app, router, "POST", "/v1/dashboards/preview", {"dashboard": body})
    assert ran.status == seen.status == 200
    for answer in (ran.json_body(), seen.json_body()):
        messages_, few, rows, counted = answer["panels"]
        assert messages_["data"]["value"] == 3000 and few["data"]["value"] == 100
        assert rows["data"]["truncated"] is True and rows["data"]["at_least"] is True
        assert rows["meta"]["more"] is True
        assert counted["data"]["total_rows"] == 3000 and counted["data"]["truncated"] is True
    document = ReportRunner(app).document(
        request(), {"name": "Weekly", "range": {"start": "-1h", "end": "now"},
                    "sections": [{"id": "sec_01", "dashboard_id": made.json_body()["id"]}]},
        float(NOW))
    messages_, few, rows, counted = document["sections"][0]["blocks"]
    assert messages_["data"]["value"] == 3000 and messages_["table"]["rows"] == [[3000]]
    assert few["data"]["value"] == 100 and messages_["cut"] is None
    assert (rows["cut"]["kept"], rows["cut"]["of"], rows["cut"]["at_least"]) == (2000, 2001, True)
    assert (counted["cut"]["kept"], counted["cut"]["of"], counted["cut"]["at_least"]) \
        == (2000, 3000, False)
    assert document["errors"] == 0


def test_the_shape_alone_marks_a_number_it_cannot_know():
    """`shape` has the result and nothing to ask: the events read are the number, and
    it says that more match. Without the parsed query `matched` is not trusted at all."""
    from trailgrep.dashboards.shape import events_counted
    app = messages()
    cut = app.query(Principal.system(), "msg=*ell*", NOW - 3600, NOW, 2000)
    assert cut.meta["more"] is True and cut.meta["exact"] is False
    found = shape("stat", cut, parse("msg=*ell*"), {})
    assert found["value"] == 2000 and found["at_least"] is True
    assert events_counted(found) is False
    exact = app.query(Principal.system(), "_type=t", NOW - 3600, NOW, 2000)
    assert shape("stat", exact, parse("_type=t"), {})["value"] == 3000
    unknown = shape("stat", exact, None, {})
    assert unknown["value"] == 2000 and unknown["at_least"] is True
    staged = app.query(Principal.system(), "_type=t | where n < 100", NOW - 3600, NOW, 2000)
    found = shape("stat", staged, parse("_type=t | where n < 100"), {})
    assert found == {"kind": "stat", "value": 100, "label": "events", "unit": None,
                     "sparkline": None}
    assert events_counted(found) is True


def test_a_number_that_is_the_first_of_several_rows_says_how_many():
    """`stats ... by` gives a row for each group, and a single number shows the first.
    It says that the result has more rows; one row, as a number is meant for, says
    nothing."""
    app = messages()
    data = run_one(app, "_type=t | eval half=if(n < 1000, \"low\", \"high\") "
                        "| stats count() by half | sort -count", "stat")["data"]
    assert data["value"] == 2000 and data["total_rows"] == 2
    assert run_one(app, "_type=t | stats count()", "stat")["data"] == {
        "kind": "stat", "value": 3000, "label": "count", "unit": None, "sparkline": None}


# --------------------------------------------------------------------------- tables


@pytest.mark.parametrize("query,total,at_least", [
    ("_type=t", 3000, False),              # the engine counted the matches
    ("msg=*ell*", PANEL_ROWS, True),       # checked row by row: nobody counted
    ("_type=t | sort msg", PANEL_ROWS, True),
])
def test_a_table_of_events_cut_at_what_a_panel_reads_says_so(query, total, at_least):
    """`rows: 5000` is the most a table may ask for; a panel reads 2,000 events. 3,000
    match, so the table holds a part of them."""
    panel = run_one(messages(), query, "table", {"rows": 5000})
    data = panel["data"]
    assert len(data["rows"]) == PANEL_ROWS and data["truncated"] is True
    assert data["total_rows"] == total and data.get("at_least", False) is at_least
    assert panel["meta"]["more"] is True


def test_a_table_of_events_that_holds_them_all_says_nothing():
    panel = run_one(messages(), "_type=t n<100", "table", {"rows": 500})
    data = panel["data"]
    assert len(data["rows"]) == 100 and data["total_rows"] == 100
    assert data["truncated"] is False and "at_least" not in data
    assert panel["meta"]["more"] is False
    # cut by its own `rows` only: the total is the events the query returned
    panel = run_one(messages(), "_type=t | where n < 100", "table", {"rows": 10})
    assert len(panel["data"]["rows"]) == 10 and panel["data"]["total_rows"] == 100
    assert panel["data"]["truncated"] is True and "at_least" not in panel["data"]


def test_a_table_cut_at_the_scan_limit_says_that_its_total_is_a_lower_bound():
    panel = run_one(Held(messages(), max_scan=1000), "msg=*ell*", "table", {"rows": 5000})
    data = panel["data"]
    assert len(data["rows"]) == 1000 and data["truncated"] is True
    assert data["at_least"] is True and panel["partial"] is True


def test_a_table_of_more_rows_than_a_shape_draws_counts_them_all():
    """6,000 rows: the shape keeps 5,000 at most, and `total_rows` is still 6,000."""
    panel = run_one(per_minute(), "_type=t | stats count() by n", "table", {"rows": 5000},
                    start="-5d")
    data = panel["data"]
    assert len(data["rows"]) == MAX_ROWS and data["total_rows"] == 6000
    assert data["truncated"] is True and "at_least" not in data


# --------------------------------------------------------------------------- over time


def minutes(count):
    return [{"_time": stamp(NOW - 60 - 60 * number), "_id": "m%05d" % number, "_type": "t",
             "n": number} for number in range(count)]


def per_minute():
    """6,000 events, one a minute, the newest a minute ago with `n` 0."""
    return kept("minutes", lambda: minutes(6000))


def test_a_number_over_a_time_chart_adds_up_every_bucket():
    """6,000 events, one a minute. The trend line has room for 5,000 points; the number
    is the sum of all 6,000 buckets, and the line says which part it shows."""
    app = per_minute()
    assert run_one(app, "_type=t | stats count()", "stat", start="-5d")["data"]["value"] == 6000
    data = run_one(app, "_type=t | timechart span=1m count()", "stat", start="-5d")["data"]
    assert data["value"] == 6000
    assert len(data["sparkline"]) == MAX_ROWS
    assert data["sparkline_cut"] == {"kept": MAX_ROWS, "of": 6000}
    # the line ends at the newest bucket, where the range ends
    assert data["sparkline"][-1] == {"t": stamp(NOW - 60), "v": 1}
    assert data["sparkline"][0] == {"t": stamp(NOW - 60 * MAX_ROWS), "v": 1}


def test_a_number_over_a_time_chart_of_another_aggregate_is_the_newest_bucket():
    """`max(n)` is not added up: the number is the last bucket, which is the newest one
    and not the 5,000th of 6,000."""
    data = run_one(per_minute(), "_type=t | timechart span=1m max(n) as top", "stat",
                   start="-5d")["data"]
    assert data["value"] == 0                 # the newest minute holds n=0
    assert data["sparkline"][-1]["v"] == 0 and data["sparkline_cut"]["of"] == 6000


def test_a_short_trend_line_says_nothing():
    data = run_one(app_with(minutes(30)), "_type=t | timechart span=1m count()", "stat")["data"]
    assert data["value"] == 30 and "sparkline_cut" not in data and "at_least" not in data


# --------------------------------------------------------------------------- heat map


def grid(hosts):
    events = []
    for number in range(hosts * 2):
        events.append({"_time": stamp(NOW - 1 - number), "_id": "h%04d" % number, "_type": "t",
                       "host": "host-%03d" % (number % hosts),
                       "outcome": "ok" if number < hosts else "failed"})
    return events


def test_a_heat_map_that_leaves_columns_out_says_so():
    """60 hosts by 2 outcomes, 50 columns when `limit` is not set: 10 hosts are not in
    the grid."""
    app = app_with(grid(60))
    data = run_one(app, "_type=t | stats count() by host, outcome", "heatmap")["data"]
    assert len(data["x"]) == 50 and sum(cell[2] for cell in data["cells"]) == 100
    assert data["truncated"] is True
    # with room for every host nothing is left out, and nothing is said
    whole = run_one(app, "_type=t | stats count() by host, outcome", "heatmap",
                    {"limit": 60})["data"]
    assert len(whole["x"]) == 60 and sum(cell[2] for cell in whole["cells"]) == 120
    assert whole["truncated"] is False
    # exactly at the limit
    at_limit = run_one(app_with(grid(50)), "_type=t | stats count() by host, outcome",
                       "heatmap")["data"]
    assert len(at_limit["x"]) == 50 and at_limit["truncated"] is False


# --------------------------------------------------------------------------- variables


def hosts(count):
    return [{"_time": stamp(NOW - 1 - number), "_id": "v%04d" % number, "_type": "t",
             "host": "host-%04d" % number} for number in range(count)]


HOST = {"name": "host", "type": "query",
        "query": "_type=t | eval h=lower(host) | stats count() by h | fields h"}


def variable_of(app, variable=HOST):
    body = board([{"query": "_type=t host=$host | stats count()", "chart": "stat"}],
                 variables=[variable])
    return Runner(app, cache_seconds=0).run(request(), body)["variables"][0]


def test_choices_from_a_query_that_stopped_at_the_scan_limit_say_so():
    """300 hosts; the query of the variable reads 100 events and stops. The 100 hosts
    it lists are a part of the choices, and the variable says so as a panel does."""
    shown = variable_of(Held(app_with(hosts(300)), max_scan=100))
    assert len(shown["options"]) == 100 and shown["error"] is None
    assert shown["partial"] is True and shown["truncated"] is False
    assert any("scan limit" in note for note in shown["notes"]), shown["notes"]


def test_more_choices_than_a_variable_lists_are_counted():
    """600 hosts: the first 500 are listed, and the variable says there are 600."""
    shown = variable_of(app_with(hosts(600)))
    assert len(shown["options"]) == VARIABLE_OPTIONS
    assert shown["truncated"] is True and shown["total_options"] == 600
    assert shown["partial"] is False and shown["notes"] == []
    assert shown["options"][0] == {"value": "host-0000", "label": "host-0000"}


def test_a_whole_list_of_choices_says_nothing():
    shown = variable_of(app_with(hosts(VARIABLE_OPTIONS)))
    assert len(shown["options"]) == VARIABLE_OPTIONS
    assert shown["partial"] is False and shown["truncated"] is False
    assert shown["notes"] == [] and "total_options" not in shown
    fixed = variable_of(app_with(hosts(3)), {"name": "host", "type": "list",
                                             "values": ["host-0000", "host-0001"]})
    assert fixed["partial"] is False and fixed["truncated"] is False and fixed["notes"] == []
    typed = variable_of(app_with(hosts(3)), {"name": "host", "type": "text"})
    assert typed["options"] == [] and typed["truncated"] is False
