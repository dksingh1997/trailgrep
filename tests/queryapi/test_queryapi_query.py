"""POST /v1/query, POST /v1/query/validate and GET /v1/query/history."""

import pytest
from queryapi_testlib import data, make_events

LOGINS = "_index=prod eventName:ConsoleLogin"


# --------------------------------------------------------------------------- run


def test_events_query_returns_the_result_object(api):
    response = api("POST", "/v1/query", {"query": LOGINS, "start": "-3h", "end": "now"})
    assert response.status == 200
    found = data(response)
    assert sorted(found) == ["columns", "events", "meta", "rows"]
    assert found["columns"] is None and found["rows"] is None
    assert len(found["events"]) == 24            # every fifth of 120 events
    assert found["events"][0]["_id"] == "prod-0000"      # newest first
    assert {event["eventName"] for event in found["events"]} == {"ConsoleLogin"}
    for key in ("exact", "pushdown", "partial", "matched", "scanned", "notes", "total_ms"):
        assert key in found["meta"]
    assert found["meta"]["matched"] == 24


def test_table_query_returns_columns_and_rows(api):
    found = data(api("POST", "/v1/query", {"query": "_index=prod | stats count() by eventName",
                                           "start": "-3h"}))
    assert found["events"] is None
    assert found["columns"] == ["eventName", "count"]
    assert sorted(found["rows"]) == [["AssumeRole", 24], ["ConsoleLogin", 24],
                                     ["CreateAccessKey", 24], ["GetObject", 24],
                                     ["PutObject", 24]]


def test_limit_defaults_to_100_and_can_be_set(api):
    assert len(data(api("POST", "/v1/query", {"query": "_index=prod"}))["events"]) == 100
    assert len(data(api("POST", "/v1/query", {"query": "_index=prod", "limit": 7}))["events"]) == 7
    assert data(api("POST", "/v1/query", {"query": "_index=prod", "limit": 0}))["events"] == []


def test_events_cut_by_the_limit_say_so(api, app):
    cut = data(api("POST", "/v1/query", {"query": "_index=prod", "limit": 7}))["meta"]
    assert cut["matched"] == 120 and cut["more"] is True
    assert cut["notes"] == ["Only the first 7 events are shown; narrow the time range, add a "
                            "filter or raise `limit`."]
    # Exactly as many as match, and more than match: nothing is cut. No guess from counts.
    for limit in (120, 500):
        whole = data(api("POST", "/v1/query", {"query": "_index=prod", "limit": limit}))["meta"]
        assert whole["more"] is False and whole["notes"] == [], limit
    # A count-only request (limit 0) says more match, and has nothing to say about "shown".
    count = data(api("POST", "/v1/query", {"query": "_index=prod", "limit": 0}))
    assert count["events"] == [] and count["meta"]["more"] is True
    assert count["meta"]["matched"] == 120 and count["meta"]["notes"] == []
    table = data(api("POST", "/v1/query", {"query": "_index=prod | stats count() by bytes",
                                           "limit": 7}))
    assert len(table["rows"]) == 120 and table["meta"]["notes"] == []
    assert table["meta"]["more"] is False
    # Events that pass through stages are cut and reported in the same way.
    staged = data(api("POST", "/v1/query", {"query": "_index=prod | where bytes >= 0",
                                            "limit": 5}))["meta"]
    assert staged["more"] is True and staged["notes"][-1].startswith("Only the first 5 events")


def test_a_read_the_scan_limit_stopped_is_reported_by_the_executors_own_note(api):
    found = data(api("POST", "/v1/query", {"query": "_index=prod | where bytes >= 0",
                                           "max_scan": 10, "limit": 50}))
    meta = found["meta"]
    assert len(found["events"]) == 10
    assert meta["more"] is True and meta["partial"] is True and meta["exact"] is False
    # One note, which names the limit that stopped the read; nothing points at `limit`.
    assert len(meta["notes"]) == 1 and "scan limit is 10" in meta["notes"][0]
    none = data(api("POST", "/v1/query", {"query": "_index=prod | where bytes < 0",
                                          "max_scan": 10}))
    assert none["events"] == [] and none["meta"]["more"] is True
    assert len(none["meta"]["notes"]) == 1


def test_the_most_one_query_returns_comes_from_the_server_setting(api, app):
    app.config["query_max_limit"] = 50
    found = data(api("POST", "/v1/query", {"query": "_index=prod", "limit": 80}))
    assert len(found["events"]) == 50 and found["meta"]["more"] is True
    assert found["meta"]["notes"] == [
        "Only the first 50 events are shown; narrow the time range or add a filter.",
        "`limit` was lowered from 80 to 50, the most one query may return."]
    under = data(api("POST", "/v1/query", {"query": "_index=secret", "limit": 80}))
    assert len(under["events"]) == 10 and under["meta"]["more"] is False
    assert under["meta"]["notes"] == [
        "`limit` was lowered from 80 to 50, the most one query may return."]


def test_meta_always_has_more_and_engine_queries(api):
    for text in ("_index=prod", "_index=prod | stats count()", "_index=prod | head 3",
                 "_index=prod | sort bytes | head 3", ""):
        meta = data(api("POST", "/v1/query", {"query": text}))["meta"]
        assert isinstance(meta["more"], bool), text
        assert isinstance(meta["engine_queries"], int) and meta["engine_queries"] >= 1, text
    # `head 3` asked for three and got them: nothing was cut short.
    assert data(api("POST", "/v1/query", {"query": "_index=prod | head 3"}))["meta"]["more"] is False


def test_the_result_has_the_shape_of_the_web_fixture(api):
    import io
    import json
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "..", "web", "mock", "POST_v1_query.json")
    if not os.path.exists(path):
        pytest.skip("no web fixture in this tree")
    with io.open(path, encoding="utf-8") as handle:
        wanted = json.load(handle)
    found = data(api("POST", "/v1/query", {"query": "_index=prod | stats count() by eventName"}))
    assert set(found) == set(wanted)
    assert set(wanted["meta"]) <= set(found["meta"])
    for name in wanted["meta"]:
        assert type(found["meta"][name]) is type(wanted["meta"][name]), name


def test_limit_above_the_maximum_is_brought_down(api, app, monkeypatch):
    seen = []
    real = app.query

    def spy(request, text, start=None, end=None, limit=100, max_scan=None, source="api"):
        seen.append((limit, max_scan))
        return real(request, text, start, end, limit=limit, max_scan=max_scan, source=source)

    monkeypatch.setattr(app, "query", spy)
    response = api("POST", "/v1/query", {"query": "_index=prod", "limit": 999999,
                                         "max_scan": 5000})
    assert response.status == 200
    assert seen == [(10000, 5000)]
    assert data(response)["meta"]["notes"] == [
        "`limit` was lowered from 999999 to 10000, the most one query may return."]


def test_relative_and_rfc3339_times_bound_the_search(api):
    relative = data(api("POST", "/v1/query", {"query": "_index=prod", "start": "-30m",
                                              "limit": 1000}))
    assert len(relative["events"]) == 30         # one event a minute
    absolute = data(api("POST", "/v1/query", {
        "query": "_index=prod", "start": "2026-12-24T11:00:00Z",
        "end": "2026-12-24T11:10:00Z", "limit": 1000}))
    assert len(absolute["events"]) == 10
    assert {event["_time"][:16] for event in absolute["events"]} == {
        "2026-12-24T11:0%d" % minute for minute in range(10)}


def test_a_long_table_is_cut_and_says_so(api, app):
    app.config["query_max_limit"] = 3
    found = data(api("POST", "/v1/query", {"query": "_index=prod | stats count() by eventName"}))
    assert len(found["rows"]) == 3
    assert found["meta"]["truncated"] is True and found["meta"]["more"] is True
    assert found["meta"]["notes"][-1] == ("The table has 5 rows; only the first 3 are shown. "
                                          "Use a query job or an export for all of them.")
    whole = data(api("POST", "/v1/query", {"query": "_index=prod | stats count() by status"}))
    assert len(whole["rows"]) == 2 and whole["meta"]["more"] is False
    assert "truncated" not in whole["meta"]


@pytest.mark.parametrize("body, field", [
    ({"query": 5}, "query"),
    ({"query": ["x"]}, "query"),
    ({"query": "x", "limit": -1}, "limit"),
    ({"query": "x", "limit": "ten"}, "limit"),
    ({"query": "x", "limit": True}, "limit"),
    ({"query": "x", "max_scan": 0}, "max_scan"),
    ({"query": "x", "start": "yesterdayish"}, "start"),
    ({"query": "x", "end": "soon"}, "end"),
    ({"query": "x", "start": "-1h", "end": "-2h"}, "start"),
    ({"query": "x" * 100001}, "query"),
])
def test_bad_requests_name_the_field(api, body, field):
    response = api("POST", "/v1/query", body)
    assert response.status == 400
    error = data(response)["error"]
    assert error["code"] == "invalid_request"
    assert error["field"] == field


def test_a_body_that_is_not_an_object_is_refused(api):
    assert api("POST", "/v1/query", ["query"]).status == 400


def test_a_query_that_does_not_parse_is_400_with_its_position(api):
    response = api("POST", "/v1/query", {"query": "_index=prod eventName:("})
    assert response.status == 400
    error = data(response)["error"]
    assert error["code"] == "invalid_query"
    assert error["position"] == 23
    assert "`)`" in error["message"]


def test_a_role_without_query_run_is_refused(api, app, user):
    pusher = user("pusher", "ingest")
    calls = len(app.engine.calls)
    for method, url, body in [
            ("POST", "/v1/query", {"query": LOGINS}),
            ("POST", "/v1/query/validate", {"query": LOGINS}),
            ("POST", "/v1/query/suggest", {"query": "event"}),
            ("POST", "/v1/query/histogram", {"query": LOGINS, "start": "-1h"}),
            ("POST", "/v1/query/export", {"query": LOGINS}),
            ("GET", "/v1/query/context?index=prod&event_id=prod-0001", None),
            ("POST", "/v1/query/jobs", {"query": LOGINS}),
            ("GET", "/v1/query/jobs", None),
            ("GET", "/v1/query/jobs/job_x", None),
            ("DELETE", "/v1/query/jobs/job_x", None),
            ("GET", "/v1/query/history", None)]:
        response = api(method, url, body, principal=pusher)
        assert response.status == 403, (method, url)
        assert data(response)["error"]["code"] == "forbidden"
    assert len(app.engine.calls) == calls        # nothing was searched


def test_an_index_outside_the_scope_is_refused(api, app, user):
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    assert api("POST", "/v1/query", {"query": LOGINS}, principal=scoped).status == 200
    calls = len(app.engine.calls)
    for body in ({"query": "_index=secret eventName:ConsoleLogin"},
                 {"query": "_index=prod userIdentity.userName in "
                           "{{ _index=secret | fields userIdentity.userName }}"}):
        for url in ("/v1/query", "/v1/query/histogram", "/v1/query/export", "/v1/query/jobs"):
            response = api("POST", url, dict(body, start="-1h"), principal=scoped)
            assert response.status == 403, (url, body)
            error = data(response)["error"]
            assert error["code"] == "forbidden" and error["index"] == "secret"
    assert len(app.engine.calls) == calls


def test_an_index_pattern_is_left_to_the_scoped_query(api, user):
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    assert api("POST", "/v1/query", {"query": "_index=pr* ConsoleLogin"},
               principal=scoped).status == 200


# --------------------------------------------------------------------------- validate


def test_validate_returns_the_normalised_text_and_the_plan(api, app):
    calls = len(app.engine.calls)
    found = data(api("POST", "/v1/query/validate", {
        "query": "_index=prod   eventName:ConsoleLogin |stats count() by sourceIPAddress"}))
    assert found == {
        "ok": True, "valid": True, "error": None,
        "query": "_index=prod eventName:ConsoleLogin | stats count() by sourceIPAddress",
        "stages": ["stats"],
        "indexes": ["prod"],
        "plan": {"returns": "table", "plan": "engine", "exact": True, "pushdown": True,
                 "profile": "full", "engine_queries": 2, "notes": []}}
    # The planner asks the engine small questions and reads no event.
    asked = app.engine.calls[calls:]
    assert asked and all(body.get("size") == 0 and not body.get("aggs")
                         for _, body, _, _ in asked)


def test_validate_has_the_shape_of_the_web_fixture(api):
    import io
    import json
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "..", "web", "mock",
                        "POST_v1_query_validate.json")
    if not os.path.exists(path):
        pytest.skip("no web fixture in this tree")
    with io.open(path, encoding="utf-8") as handle:
        wanted = json.load(handle)
    # The fixture's own query, as the formatter wrote it: it validates to the same stages.
    found = data(api("POST", "/v1/query/validate", {"query": wanted["query"]}))
    assert set(wanted) <= set(found) and set(wanted["plan"]) <= set(found["plan"])
    assert found["valid"] is True and found["query"] == wanted["query"]
    assert found["stages"] == wanted["stages"] and found["stages"]
    assert found["plan"]["returns"] == wanted["plan"]["returns"]
    assert found["indexes"] == ["prod", "secret"]


def test_validate_names_the_stages_and_the_indexes_searched(api, app, user):
    found = data(api("POST", "/v1/query/validate", {
        "query": "error | where bytes > 10 | rare eventName | top 3 eventName | head 2"}))
    assert found["stages"] == ["where", "rare", "top", "head"]
    assert found["indexes"] == ["prod", "secret"]            # no `_index`: every ordinary index
    assert data(api("POST", "/v1/query/validate", {"query": "error"}))["stages"] == []
    assert data(api("POST", "/v1/query/validate", {"query": "_index=pr* x"}))["indexes"] == ["prod"]
    # An index that does not exist is the error running the query gives.
    unknown = api("POST", "/v1/query/validate", {"query": "_index=nope x"})
    assert unknown.status == 400 and data(unknown)["valid"] is False
    assert data(unknown)["error"] == data(api("POST", "/v1/query",
                                              {"query": "_index=nope x"}))["error"]
    assert "unknown index" in data(unknown)["error"]["message"]
    app.engine.add("audit", [{"_time": "2026-12-24T11:00:00Z", "_type": "trailgrep:audit"}])
    assert data(api("POST", "/v1/query/validate", {"query": "x"}))["indexes"] == ["prod", "secret"]
    # `_audit` is turned into its engine index by the data scope, which the test app
    # does not have: validate answers what the query answers (the real server is in
    # test_queryapi_server).
    assert data(api("POST", "/v1/query/validate", {"query": "_index=_audit x"})).get("error") \
        == data(api("POST", "/v1/query", {"query": "_index=_audit x"})).get("error")
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    assert data(api("POST", "/v1/query/validate", {"query": "x"}, principal=scoped))[
        "indexes"] == ["prod"]


def test_validate_still_answers_when_the_engine_is_down(api, app, monkeypatch):
    from trailgrep.engine import EngineError

    def down():
        raise EngineError("connection refused")
    monkeypatch.setattr(app.engine, "list_indexes", down)
    found = data(api("POST", "/v1/query/validate", {"query": "_index=prod alice | stats count()"}))
    assert found["valid"] is True and found["indexes"] == ["prod"]      # as the query names them
    plan = found["plan"]
    assert plan["profile"] == "full" and plan["returns"] == "table"
    # Nothing is said about a plan nobody could work out.
    assert plan["plan"] is None and plan["exact"] is None and plan["pushdown"] is None
    assert len(plan["notes"]) == 2 and all("did not answer" in note for note in plan["notes"])


def test_validate_plan_for_an_events_query(api):
    plan = data(api("POST", "/v1/query/validate",
                    {"query": "error | where bytes > 10"}))["plan"]
    assert plan["returns"] == "events" and plan["pushdown"] is False and plan["exact"] is True
    assert plan["plan"] == "rows"                 # `where` is run by the server


PLANNED = [
    "_index=prod eventName:ConsoleLogin | stats count() by sourceIPAddress",
    "_index=prod | stats count() by eventName, sourceIPAddress, status, bytes",
    "_index=prod | eval big = bytes > 100 | stats count() by big",
    "_index=prod | stats dc(userIdentity.userName) as people",
    "_index=prod | top 3 eventName",
    "_index=prod status>=500 | stats count()",
    "_index=prod errorCode=* | stats values(eventName)",
    "_index=prod | sort bytes | head 3",
    "alice",
    "_index=archive eventName:ConsoleLogin",
    "_index=archive eventName:ConsoleLogin | stats count() by sourceIPAddress",
    "_index=archive userIdentity.arn:user | stats count() by eventName",
    "eventName:Console* | stats count() by status",
]


@pytest.mark.parametrize("query", PLANNED)
def test_validate_gives_the_plan_the_query_then_follows(api, app, query):
    app.engine.create_index("archive", profile="compact")
    app.engine.add("archive", make_events(40, index_tag="archive"))
    plan = data(api("POST", "/v1/query/validate", {"query": query, "start": "all"}))["plan"]
    ran = data(api("POST", "/v1/query", {"query": query, "start": "all"}))
    assert plan["pushdown"] is ran["meta"]["pushdown"], (plan, ran["meta"])
    assert plan["exact"] is ran["meta"]["exact"], (plan, ran["meta"])
    assert plan["plan"] == ("engine" if ran["meta"]["pushdown"] else
                            "rows" if "|" in query else "events")
    assert plan["returns"] == ("events" if ran["rows"] is None else "table")


def test_validate_does_not_take_a_pushdown_plan_for_a_pushdown(api, app):
    # The engine could aggregate this first stage, and the query still reads rows: a
    # stage before it changes the rows. The plan says what happens, not what could.
    from trailgrep.query import parse, plan_pushdown
    query = "_index=prod | eval big = bytes > 100 | stats count() by big"
    assert plan_pushdown(parse("_index=prod | stats count() by big").stages[0]) is not None
    plan = data(api("POST", "/v1/query/validate", {"query": query}))["plan"]
    assert plan["pushdown"] is False and plan["plan"] == "rows"


def test_validate_says_when_the_plan_is_known_only_at_run_time(api):
    found = data(api("POST", "/v1/query/validate", {
        "query": "user in {{ eventName:ConsoleLogin | fields user }}"}))
    assert found["ok"] is True
    assert found["plan"]["exact"] is None and found["plan"]["pushdown"] is None
    assert found["plan"]["plan"] is None and found["plan"]["engine_queries"] == 0
    assert "subquery" in found["plan"]["notes"][0]


def test_validate_does_not_run_a_subquery(api, app):
    calls = len(app.engine.calls)
    for query in ("user in {{ eventName:ConsoleLogin | fields user }}",
                  "let people = {{ status=500 | fields user }}; user in $people",
                  "status=500 | join {{ eventName:ConsoleLogin | fields user }} on user"):
        assert data(api("POST", "/v1/query/validate", {"query": query}))["valid"] is True
    assert len(app.engine.calls) == calls


def test_validate_refuses_a_query_that_does_not_parse_with_its_position(api):
    response = api("POST", "/v1/query/validate", {"query": "eventName:( | stats"})
    assert response.status == 400
    found = data(response)
    assert found["ok"] is False and found["valid"] is False
    assert found["error"]["code"] == "invalid_query"
    assert found["error"]["position"] == 12
    assert found["error"]["message"]
    # The same error as running it.
    ran = data(api("POST", "/v1/query", {"query": "eventName:( | stats"}))["error"]
    assert (ran["code"], ran["position"], ran["message"]) == (
        found["error"]["code"], found["error"]["position"], found["error"]["message"])


def test_validate_accepts_an_empty_query(api):
    found = data(api("POST", "/v1/query/validate", {"query": ""}))
    assert found["ok"] is True and found["query"] == "*"


def test_validate_uses_the_weakest_profile_of_the_indexes_searched(api, app):
    app.engine.create_index("archive", profile="compact")
    one = data(api("POST", "/v1/query/validate", {"query": "_index=prod alice"}))["plan"]
    both = data(api("POST", "/v1/query/validate", {"query": "alice"}))["plan"]
    compact = data(api("POST", "/v1/query/validate",
                       {"query": "_index=archive eventName:ConsoleLogin"}))["plan"]
    assert one["profile"] == "full" and one["exact"] is True
    assert both["profile"] == "compact"
    assert compact["profile"] == "compact" and compact["plan"] == "events"


def test_validate_plans_only_for_indexes_the_caller_may_read(api, app, user):
    app.engine.create_index("archive", profile="compact")
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    plan = data(api("POST", "/v1/query/validate", {"query": "alice"}, principal=scoped))["plan"]
    assert plan["profile"] == "full"


# --------------------------------------------------------------------------- history


def test_history_lists_the_callers_own_queries_newest_first(api, user, clock):
    ann, ben = user("ann", "analyst"), user("ben", "analyst")
    api("POST", "/v1/query", {"query": LOGINS, "start": "-1h"}, principal=ann)
    clock.advance(5)
    api("POST", "/v1/query", {"query": "_index=prod | stats count()", "start": "-2h",
                              "end": "now"}, principal=ann)
    api("POST", "/v1/query", {"query": "_index=prod bob"}, principal=ben)
    found = data(api("GET", "/v1/query/history", principal=ann))
    assert sorted(found) == ["items", "next", "total"]
    assert found["next"] is None and found["total"] == 2
    assert [item["query"] for item in found["items"]] == ["_index=prod | stats count()", LOGINS]
    newest = found["items"][0]
    assert newest["start"] == "-2h" and newest["end"] == "now"
    assert newest["ran_at"] == "2026-12-24T12:00:05Z"
    assert newest["how"] == "query" and newest["runs"] == 1
    assert [item["query"] for item in data(api("GET", "/v1/query/history",
                                               principal=ben))["items"]] == ["_index=prod bob"]


def test_history_counts_a_repeat_instead_of_listing_it_twice(api, user, clock):
    ann = user("ann", "analyst")
    for _ in range(3):
        api("POST", "/v1/query", {"query": LOGINS, "start": "-1h"}, principal=ann)
        clock.advance(1)
    items = data(api("GET", "/v1/query/history", principal=ann))["items"]
    assert len(items) == 1
    assert items[0]["runs"] == 3
    assert items[0]["ran_at"] == "2026-12-24T12:00:02Z"


def test_history_is_trimmed_to_the_setting_and_paged(api, app, user, clock):
    app.store.set_setting("query", {"history_per_user": 5})
    ann = user("ann", "analyst")
    for number in range(8):
        api("POST", "/v1/query", {"query": "_index=prod bytes=%d" % number}, principal=ann)
        clock.advance(1)
    first = data(api("GET", "/v1/query/history?limit=3", principal=ann))
    assert [item["query"] for item in first["items"]] == [
        "_index=prod bytes=7", "_index=prod bytes=6", "_index=prod bytes=5"]
    assert first["next"] and first["total"] == 5
    rest = data(api("GET", "/v1/query/history?limit=3&cursor=%s" % first["next"], principal=ann))
    assert [item["query"] for item in rest["items"]] == ["_index=prod bytes=4",
                                                         "_index=prod bytes=3"]
    assert rest["next"] is None


def test_a_refused_or_invalid_query_is_not_remembered(api, user):
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    api("POST", "/v1/query", {"query": "_index=secret x"}, principal=scoped)
    api("POST", "/v1/query", {"query": "eventName:("}, principal=scoped)
    assert data(api("GET", "/v1/query/history", principal=scoped))["items"] == []
