"""Running a dashboard: variables, per-panel error isolation, the cache, concurrency."""

import threading
import time

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.dashboards import model
from trailgrep.dashboards.runner import Runner, describe_error, scope_key
from trailgrep.query import QueryError
from trailgrep.store import ValidationError

NOW = 1797854400.0   # 2026-12-21T12:00:00Z


class Clock(object):
    def __init__(self):
        self.now = NOW

    def __call__(self):
        return self.now


def make():
    clock = Clock()
    app = FakeApp(now=clock)
    events = []
    for minute in range(30):
        events.append({
            "_time": "2026-12-21T11:%02d:00.000Z" % minute, "_type": "aws:cloudtrail",
            "eventName": "GetObject" if minute % 2 else "PutObject",
            "ecs": {"cloud": {"account": {"id": "111122223333" if minute % 3 else "444455556666"}},
                    "user": {"name": "u%d" % (minute % 3)}}})
    app.engine.add("main", events)
    return app, clock


def request(principal=None, access=None):
    found = Request.build("POST", "/v1/dashboards/x/run")
    found.principal = principal or Principal.system()
    found.access = access or AllowAll(found.principal)
    return found


def board(panels, variables=None, **extra):
    body = {"name": "Test", "panels": panels, "variables": variables or [],
            "range": {"start": "-1h", "end": "now"}}
    body.update(extra)
    return model.clean(body)


def panel(query, chart="stat", **extra):
    out = {"query": query, "chart": chart}
    out.update(extra)
    return out


ACCOUNT = {"name": "account", "label": "Account", "type": "query", "multi": True, "all": True,
           "query": "_type=aws:cloudtrail | stats count() by ecs.cloud.account.id "
                    "| sort -count | fields ecs.cloud.account.id"}


def test_run_shape():
    app, _ = make()
    body = board([panel("* | count", title="Events"),
                  panel("* | timechart span=30m count()", "timechart")])
    out = Runner(app).run(request(), body)
    assert set(out) == {"range", "generated_at", "variables", "panels", "errors"}
    assert out["range"] == {"start": "2026-12-21T11:00:00Z", "end": "2026-12-21T12:00:00Z",
                            "relative": True}
    assert out["generated_at"] == "2026-12-21T12:00:00Z" and out["errors"] == 0
    first, second = out["panels"]
    assert set(first) == {"id", "title", "chart", "render", "query", "resolved_query", "status",
                          "error", "data", "meta", "partial", "notes", "needs", "range",
                          "cached", "ms"}
    assert first["partial"] is False and first["notes"] == [] and first["needs"] is None
    assert first["id"] == "pnl_01" and first["title"] == "Events" and first["status"] == "ok"
    assert first["data"]["value"] == 30 and first["error"] is None
    assert first["range"] == {"start": "2026-12-21T11:00:00Z", "end": "2026-12-21T12:00:00Z",
                              "inherited": True}
    assert set(first["meta"]) == {"exact", "approximate", "partial", "more", "matched",
                                  "scanned", "notes"}
    # `timechart` is stored as written and drawn as a line
    assert second["chart"] == "timechart" and second["render"] == "line"
    assert second["data"]["series"][0]["values"] == [30, 0]


def test_one_bad_panel_does_not_stop_the_others():
    app, _ = make()
    body = board([
        panel("* | count"),
        panel("* | wher broken"),                                   # does not parse
        panel("_index=missing_index | count"),                      # fails when it runs
        panel("eventName=$nope | count"),                           # not a variable here
        panel("ecs.user.name=$user | count"),                       # a variable with no value
        panel("* | top 3 eventName", "bar"),
    ], variables=[{"name": "user", "type": "text", "all": False}])
    out = Runner(app).run(request(), body)
    statuses = [item["status"] for item in out["panels"]]
    assert statuses == ["ok", "error", "error", "error", "error", "ok"]
    assert out["errors"] == 4
    broken = out["panels"][1]
    assert broken["error"]["code"] == "invalid_query" and broken["data"] is None
    assert broken["error"]["position"] == 4 and "wher" in broken["error"]["message"]
    assert out["panels"][2]["error"]["code"] == "invalid_query"
    unknown = out["panels"][3]["error"]            # the editor shows which name is wrong
    assert unknown["code"] == "invalid_variable" and unknown["variable"] == "nope"
    assert unknown["message"].startswith("$nope is not a variable of this dashboard.")
    assert out["panels"][3]["data"] is None
    assert out["panels"][4]["error"] == {
        "code": "invalid_variable", "message": "$user has no value. Pick one above.",
        "variable": "user", "position": None}
    assert out["panels"][0]["data"]["value"] == 30
    assert out["panels"][5]["data"]["categories"] == ["GetObject", "PutObject"]


def test_a_panel_that_crashes_is_reported_without_details():
    app, _ = make()
    real = app.query
    lines = []
    app.log = lines.append

    def flaky(req, text, *args, **kwargs):
        if "eventName" in text:
            raise RuntimeError("connection reset by /var/secret/path")
        return real(req, text, *args, **kwargs)

    app.query = flaky
    out = Runner(app).run(request(), board([panel("* | count"),
                                            panel("eventName=GetObject | count")]))
    assert [item["status"] for item in out["panels"]] == ["ok", "error"]
    error = out["panels"][1]["error"]
    assert error["code"] == "internal_error" and "RuntimeError" in error["message"]
    assert "secret" not in error["message"] and "secret" in lines[0]


def test_describe_error():
    assert describe_error(QueryError("bad stage", 7)) == {
        "code": "invalid_query", "message": "bad stage", "position": 7}
    assert describe_error(ValidationError("no", field="x")) == {
        "code": "invalid_resource", "message": "no", "field": "x", "position": None}


def test_variables_from_a_query_a_list_and_text():
    app, _ = make()
    body = board(
        [panel("ecs.cloud.account.id=$account ecs.user.name=$user eventName=$event | count")],
        variables=[ACCOUNT,
                   {"name": "user", "type": "text"},
                   {"name": "event", "type": "list", "values": ["GetObject", "PutObject"]}])
    runner = Runner(app)
    out = runner.run(request(), body)
    account, user, event = out["variables"]
    assert set(account) == {"name", "label", "type", "multi", "all", "options", "value", "error",
                            "partial", "truncated", "notes"}
    # every choice is listed, and the variable says so
    assert account["partial"] is False and account["truncated"] is False
    assert account["notes"] == []
    assert account["options"] == [{"value": "111122223333", "label": "111122223333"},
                                  {"value": "444455556666", "label": "444455556666"}]
    assert account["value"] == {"all": True} and account["error"] is None
    assert user["value"] == {"all": True} and user["options"] == []
    assert event["value"] == "GetObject"          # no default and no All: the first choice
    assert out["panels"][0]["data"]["value"] == 15
    assert out["panels"][0]["resolved_query"] == 'eventName="GetObject" | stats count()'

    out = runner.run(request(), body, {"account": ["444455556666"], "user": "u0",
                                       "event": "PutObject"})
    assert out["panels"][0]["data"]["value"] == 5
    assert out["variables"][0]["value"] == ["444455556666"]
    out = runner.run(request(), body, {"account": ["444455556666", "111122223333"]})
    assert out["panels"][0]["data"]["value"] == 15
    # a hostile value is searched for, not run
    out = runner.run(request(), body, {"user": 'u0" or ecs.user.name="u1'})
    assert out["panels"][0]["status"] == "ok" and out["panels"][0]["data"]["value"] == 0

    with pytest.raises(ValidationError) as caught:
        runner.run(request(), body, {"nope": "x"})
    assert "no variable named nope" in caught.value.message
    with pytest.raises(ValidationError):
        runner.run(request(), body, {"event": ["GetObject", "PutObject"]})   # takes one value
    with pytest.raises(ValidationError):
        runner.run(request(), body, {"event": {"all": True}})                # no All offered


def test_a_variable_query_may_use_an_earlier_variable_and_may_fail():
    app, _ = make()
    body = board([panel("ecs.user.name=$user | count"), panel("* | count")], variables=[
        ACCOUNT,
        {"name": "user", "type": "query", "all": False,
         "query": "ecs.cloud.account.id=$account | stats count() by ecs.user.name "
                  "| sort ecs.user.name | fields ecs.user.name"},
        {"name": "bad", "type": "query", "query": "* | wher x"},
        {"name": "events", "type": "query", "query": "eventName=GetObject"}])
    out = Runner(app).run(request(), body, {"account": "444455556666"})
    by_name = {item["name"]: item for item in out["variables"]}
    assert [item["value"] for item in by_name["user"]["options"]] == ["u0"]
    assert by_name["user"]["value"] == "u0"
    assert by_name["bad"]["error"]["code"] == "invalid_query" and by_name["bad"]["options"] == []
    assert "returns events" in by_name["events"]["error"]["message"]
    assert [item["status"] for item in out["panels"]] == ["ok", "ok"]
    assert out["panels"][0]["data"]["value"] == 10


def test_panel_ranges_and_the_run_range():
    app, _ = make()
    body = board([panel("* | count"),
                  panel("* | count", range={"start": "2026-12-21T11:00:00Z",
                                            "end": "2026-12-21T11:10:00Z"})])
    runner = Runner(app)
    out = runner.run(request(), body)
    assert [item["data"]["value"] for item in out["panels"]] == [30, 10]   # end is exclusive
    assert out["panels"][1]["range"] == {"start": "2026-12-21T11:00:00Z",
                                         "end": "2026-12-21T11:10:00Z", "inherited": False}
    out = runner.run(request(), body, time_range={"start": "-45m", "end": "now"})
    assert [item["data"]["value"] for item in out["panels"]] == [15, 10]
    assert out["range"]["start"] == "2026-12-21T11:15:00Z"
    out = runner.run(request(), body, panel_ids=["pnl_02"])
    assert [item["id"] for item in out["panels"]] == ["pnl_02"]
    with pytest.raises(ValidationError):
        runner.run(request(), body, panel_ids=["pnl_99"])


def test_cache_is_keyed_by_query_range_and_scope():
    app, clock = make()
    calls = []
    real = app.query

    def counting(req, text, *args, **kwargs):
        calls.append(text)
        return real(req, text, *args, **kwargs)

    app.query = counting
    runner = Runner(app, cache_seconds=30)
    body = board([panel("* | count"), panel("eventName=$event | count")],
                 variables=[{"name": "event", "type": "list",
                             "values": ["GetObject", "PutObject"]}])
    first = runner.run(request(), body)
    assert [item["cached"] for item in first["panels"]] == [False, False] and len(calls) == 2
    clock.now = NOW + 10                                  # same 30-second window
    again = runner.run(request(), body)
    assert [item["cached"] for item in again["panels"]] == [True, True] and len(calls) == 2
    assert again["panels"][0]["data"] == first["panels"][0]["data"]

    runner.run(request(), body, {"event": "PutObject"})   # another value: another query
    assert len(calls) == 3
    runner.run(request(), body, time_range={"start": "-30m", "end": "now"})   # another range
    assert len(calls) == 5
    runner.run(request(), body, refresh=True)             # asked to skip the cache
    assert len(calls) == 7

    # another caller with another data scope does not share the entry
    record = app.auth.create_user("reader-one", roles=["reader"])
    other = Principal("user", user_id=record.id, username="reader-one")
    scoped = request(other, app.access.context(other))
    assert scope_key(scoped) != scope_key(request())
    before = len(calls)
    out = runner.run(scoped, body)
    assert [item["cached"] for item in out["panels"]] == [False, False]
    assert len(calls) == before + 2
    # the same scope does: a second reader with the same role
    record = app.auth.create_user("reader-two", roles=["reader"])
    twin = Principal("user", user_id=record.id, username="reader-two")
    assert scope_key(request(twin, app.access.context(twin))) == scope_key(scoped)

    clock.now = NOW + 31                                  # the window ended
    out = runner.run(request(), body)
    assert [item["cached"] for item in out["panels"]] == [False, False]


def test_concurrency_is_bounded():
    app, _ = make()
    real = app.query
    lock = threading.Lock()
    state = {"running": 0, "peak": 0}

    def slow(req, text, *args, **kwargs):
        with lock:
            state["running"] += 1
            state["peak"] = max(state["peak"], state["running"])
        time.sleep(0.02)
        try:
            return real(req, text, *args, **kwargs)
        finally:
            with lock:
                state["running"] -= 1

    app.query = slow
    body = board([panel("eventName=E%d | count" % number) for number in range(12)])
    out = Runner(app, workers=3, cache_seconds=0).run(request(), body)
    assert len(out["panels"]) == 12 and out["errors"] == 0
    assert [item["id"] for item in out["panels"]] == ["pnl_%02d" % n for n in range(1, 13)]
    assert 2 <= state["peak"] <= 3
