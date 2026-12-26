"""Deleting the events that match a filter: preview, confirmation, hidden at once,
removed by the engine later."""

import pytest
from lifecycle_testlib import NOW, data, error, make_events, stamp

from trailgrep import lifecycle
from trailgrep.engine import PROFILES

URL = "/v1/indexes/main/deletions"
ALICE = {"query": "user.name=alice"}


def count(api, query="_index=main", **body):
    found = data(api("POST", "/v1/query", dict({"query": query + " | stats count() as n",
                                                "start": "all"}, **body)))
    return found["rows"][0][0]


def delete(api, body, **options):
    """Preview, then delete with the previewed count. Returns the deletion."""
    preview = data(api("POST", URL, dict(body, dry_run=True)))
    response = api("POST", URL, dict(body, reason="Erasure request 7",
                                     confirm=preview["count"]), **options)
    assert response.status == 201, data(response)
    return data(response)


# --------------------------------------------------------------------------- preview


def test_a_dry_run_counts_and_shows_five_events_and_deletes_nothing(api, app):
    response = api("POST", URL, dict(ALICE, dry_run=True))
    assert response.status == 200
    found = data(response)
    assert found["dry_run"] is True and found["index"] == "main"
    assert found["count"] == 10 and found["already_pending"] == 0
    assert len(found["samples"]) == 5
    assert all(event["user"]["name"] == "alice" for event in found["samples"])
    assert found["query"] == "user.name=alice"
    assert found["start"] is None and found["end"] == stamp(NOW + 1)
    # The time range is inside the query the engine gets: see `querytext.bounded`.
    assert found["engine_query"] == \
        '(_all:"alice" AND user.name:[alice TO alice]) AND _time:[* TO %d}' % (NOW + 1)
    assert found["copies"] == {"alerts": 0, "detections": 0, "cases": 0, "events_checked": 0,
                               "complete": True}
    assert count(api) == 30 and len(app.engine.events("main")) == 30
    assert app.engine.delete_tasks("main") == []
    assert data(api("GET", URL)) == {"items": [], "next": None}
    assert [item["action"] for item in app.audit_log] == ["events.delete_preview"]


def test_a_time_range_limits_what_is_deleted(api):
    # Events are a minute apart, newest at NOW - 1: ten minutes hold ten events.
    found = data(api("POST", URL, {"query": "*", "start": "-10m", "dry_run": True}))
    assert found["count"] == 10 and found["start"] == stamp(NOW - 600)
    found = data(api("POST", URL, dict(ALICE, start="-30m", end="-15m", dry_run=True)))
    assert found["count"] == 5 and found["end"] == stamp(NOW - 900)


@pytest.mark.parametrize("body, code, field", [
    ({}, "invalid_request", "query"),
    ({"query": ""}, "invalid_request", "query"),
    ({"query": "*"}, "invalid_request", "query"),                       # every event
    ({"query": "user.name=alice | head 5"}, "unsupported_filter", "query"),
    ({"query": "_index=other user.name=alice"}, "unsupported_filter", "query"),
    ({"query": "user.name=("}, "invalid_query", None),
    ({"query": "user.name=alice", "limit": 5}, "invalid_request", "limit"),
    ({"query": "user.name=alice", "dry_run": "yes"}, "invalid_request", "dry_run"),
    ({"query": "user.name=alice", "start": "yesterday"}, "invalid_request", "start"),
    ({"query": "user.name=alice", "start": "-1h", "end": "-2h"}, "invalid_request", "start"),
])
def test_requests_that_are_refused(api, app, body, code, field):
    response = api("POST", URL, dict({"dry_run": True}, **body))
    assert response.status == 400, data(response)
    assert error(response)["code"] == code and error(response).get("field") == field
    assert app.engine.delete_tasks("main") == []


def test_a_filter_the_engine_cannot_answer_exactly_is_refused(api, app):
    # `main` has the lean profile: it keeps no tokens per field, so `field:word` needs
    # every hit checked after the engine. Such a filter cannot be a deletion.
    response = api("POST", URL, {"query": "user.email:example", "dry_run": True})
    assert response.status == 400
    assert error(response)["code"] == "inexact_filter"
    assert "exactly" in error(response)["message"]
    for query in ("user.name=al*ce", "eventName=*Login"):
        response = api("POST", URL, {"query": query, "dry_run": True})
        assert response.status == 400, query
        assert error(response)["code"] in ("inexact_filter", "unsupported_filter"), query
    assert app.engine.delete_tasks("main") == []


def test_a_word_or_a_phrase_anywhere_in_the_event_can_be_deleted(api):
    found = data(api("POST", URL, {"query": '"bob@example.com"', "dry_run": True}))
    assert found["count"] == 10
    assert found["engine_query"] == '(_all:"bob example com") AND _time:[* TO %d}' % (NOW + 1)
    found = data(api("POST", URL, {"query": "user.name=alice or user.name=bob",
                                   "dry_run": True}))
    assert found["count"] == 20
    found = data(api("POST", URL, {"query": "user.name=alice and not eventName=GetObject",
                                   "dry_run": True}))
    assert found["count"] == 5


def test_a_delete_query_that_matches_other_events_than_the_filter_is_refused(api, app,
                                                                            monkeypatch):
    # The engine's own language would match one event more than the filter does.
    real = type(app.engine).count_delete_query

    def off_by_one(self, name, query, start=None, end=None, within=None):
        return real(self, name, query, start, end, within) + (0 if within is not None else 1)
    monkeypatch.setattr(type(app.engine), "count_delete_query", off_by_one)
    response = api("POST", URL, dict(ALICE, dry_run=True))
    assert response.status == 409
    found = error(response)
    assert found["code"] == "filter_mismatch"
    assert (found["filter_count"], found["engine_count"], found["common"]) == (10, 11, 10)
    assert app.engine.delete_tasks("main") == []


def test_a_number_that_is_also_text_in_another_event_is_caught(api, app):
    # `status=500` matches the number 500. The engine's query language also reads its
    # bound as text, so on an index that holds the text "500" the two would differ.
    app.engine.add("main", [{"_time": stamp(NOW - 5), "_id": "text-500", "status": "500 Internal"}])
    assert data(api("POST", URL, {"query": "status=500", "dry_run": True}))["count"] == 3


def test_an_engine_that_refuses_the_delete_query_deletes_nothing(api, app, monkeypatch):
    from trailgrep.engine import EngineError

    def refuse(self, name, query, start=None, end=None, within=None):
        raise EngineError("engine returned 400: cannot parse", status=400)
    monkeypatch.setattr(type(app.engine), "count_delete_query", refuse)
    response = api("POST", URL, dict(ALICE, dry_run=True))
    assert response.status == 400 and error(response)["code"] == "unsupported_filter"
    assert "did not accept" in error(response)["message"]


def test_the_time_range_is_written_the_way_the_engine_reads_it(api, app, monkeypatch):
    # An engine that does not take epoch seconds for a time: the next way of writing the
    # range is tried, and the one the three counts agree on is used for the task.
    import re
    from trailgrep.engine import EngineError
    real = type(app.engine).count_delete_query
    asked = []

    def no_epoch(self, name, query, start=None, end=None, within=None):
        asked.append(query)
        if re.search(r"_time:\[[*0-9]+ TO [0-9]+\}", query):
            raise EngineError("engine returned 400: not a date", status=400)
        return real(self, name, query, start, end, within)
    monkeypatch.setattr(type(app.engine), "count_delete_query", no_epoch)
    made = delete(api, dict(ALICE, start="-10m"))
    written = lambda moment: stamp(moment).replace(":", "\\:")  # noqa: E731
    assert made["count"] == 4
    assert made["engine_query"].endswith(
        " AND _time:[%s TO %s}" % (written(NOW - 600), written(NOW + 1)))
    # Epoch seconds, then RFC 3339 as it is (the fake engine stops at its colons), then
    # with the colons escaped.
    assert ["\\:" in query for query in asked[:5]] == [False, False, True, True, False]
    assert [task["query"] for task in app.engine.delete_tasks("main")] == [made["engine_query"]]
    assert app.engine.mature() == 4


def test_a_time_range_the_engine_reads_differently_deletes_nothing(api, app, monkeypatch):
    # Every way of writing the range parses, and none selects the events of the range.
    real = type(app.engine).count_delete_query

    def lax(self, name, query, start=None, end=None, within=None):
        return real(self, name, query.split(" AND _time:")[0], start, end, within)
    monkeypatch.setattr(type(app.engine), "count_delete_query", lax)
    response = api("POST", URL, dict(ALICE, start="-10m", dry_run=True))
    assert response.status == 409 and error(response)["code"] == "filter_mismatch"
    assert (error(response)["filter_count"], error(response)["engine_count"]) == (4, 10)
    assert app.engine.delete_tasks("main") == []


def test_an_engine_without_delete_tasks_says_so(api, app, monkeypatch):
    monkeypatch.setattr(type(app.engine), "delete_matching", None)
    response = api("POST", URL, dict(ALICE, dry_run=True))
    assert response.status == 400 and error(response)["code"] == "unsupported_engine"


# --------------------------------------------------------------------------- the deletion


def test_a_deletion_needs_a_reason_and_the_previewed_count(api, app):
    for body, status, code in [
            (dict(ALICE), 400, "invalid_request"),                       # no reason
            (dict(ALICE, reason="why"), 409, "confirm_mismatch"),        # no confirm
            (dict(ALICE, reason="why", confirm=9), 409, "confirm_mismatch"),
            (dict(ALICE, reason="why", confirm="10"), 409, "confirm_mismatch"),
            (dict(ALICE, reason="why", confirm=True), 409, "confirm_mismatch")]:
        response = api("POST", URL, body)
        assert response.status == status, body
        assert error(response)["code"] == code, body
    assert error(api("POST", URL, dict(ALICE, reason="why", confirm=9)))["count"] == 10
    assert count(api) == 30 and app.engine.delete_tasks("main") == []
    nothing = api("POST", URL, {"query": "user.name=nobody", "reason": "why", "confirm": 0})
    assert nothing.status == 409 and error(nothing)["code"] == "nothing_to_delete"


def test_the_events_are_hidden_at_once_and_removed_when_the_engine_catches_up(api, app, life):
    made = delete(api, ALICE)
    assert made["state"] == "pending" and made["count"] == 10 and made["opstamp"] == 1
    assert made["reason"] == "Erasure request 7" and made["dry_run"] is False
    assert made["id"].startswith("del_") and "exclusion" not in made
    # The engine has not removed anything yet ...
    assert len(app.engine.events("main")) == 30
    assert [task["query"] for task in app.engine.delete_tasks("main")] == [made["engine_query"]]
    # ... and no query shows the events.
    assert count(api) == 20
    assert count(api, "_index=main user.name=alice") == 0
    assert count(api, "*") == 26                      # main and other, nothing named
    assert data(api("GET", URL))["items"][0]["state"] == "pending"
    # A tick before the engine has applied the task changes nothing.
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
    assert lifecycle.pending_exclusions(["main"], app=app) != []
    app.engine.mature()
    assert life.tick()["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
    shown = data(api("GET", URL))["items"][0]
    assert shown["state"] == "applied" and shown["applied_at"] == stamp(NOW)
    assert shown["progress"] == {"splits": 1, "splits_done": 1}
    assert lifecycle.pending_exclusions(["main"], app=app) == []
    assert len(app.engine.events("main")) == 20 and count(api) == 20
    actions = [item["action"] for item in app.audit_log]
    assert actions == ["events.delete_preview", "events.delete", "events.delete_applied"]
    record = app.audit_log[1]
    assert record["target"] == "main"
    assert record["detail"]["query"] == "user.name=alice" and record["detail"]["count"] == 10
    assert record["detail"]["reason"] == "Erasure request 7"


def test_an_index_says_how_many_of_its_events_are_being_removed(api, app, life):
    def shown(name="main"):
        found = data(api("GET", "/v1/indexes/" + name))
        return found["events"], found["pending_deletion_events"]
    # The real engine counts an event until it has applied its deletion.
    app.engine.describe = lambda name: {"num_published_docs": len(app.engine.events(name))}
    assert shown() == (30, 0)
    delete(api, ALICE)
    assert shown() == (30, 10) and shown("other") == (6, 0)
    assert lifecycle.pending_deletion_events(app) == {"main": 10}
    # A second request counts only what the first does not cover already.
    delete(api, {"query": "user.name=alice or user.name=bob"})
    listed = dict((item["name"], item) for item in data(api("GET", "/v1/indexes"))["items"])
    assert listed["main"]["pending_deletion_events"] == 20 and listed["main"]["events"] == 30
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 2
    assert shown() == (10, 0) and lifecycle.pending_deletion_events(app) == {}
    # An engine that does not describe its indexes: the count is a query's, which has
    # left the events out already, so none of it is being removed.
    del app.engine.describe
    delete(api, {"query": "user.name=carol"})
    events, removing = shown()
    assert events == count(api) and removing == 0


def test_every_query_endpoint_leaves_the_events_out(api, app):
    delete(api, ALICE)
    events = data(api("POST", "/v1/query", {"query": "_index=main", "start": "all",
                                            "limit": 100}))
    assert len(events["events"]) == 20 and events["meta"]["matched"] == 20
    assert not [e for e in events["events"] if e["user"]["name"] == "alice"]
    chart = data(api("POST", "/v1/query/histogram", {"query": "_index=main", "start": "-1h"}))
    assert chart["total"] == 20
    export = api("POST", "/v1/query/export", {"query": "_index=main user.name=*",
                                              "start": "all", "format": "jsonl"})
    lines = [line for line in b"".join(export.body).decode("utf-8").splitlines() if line]
    assert len(lines) == 20 and not [line for line in lines if "alice" in line]
    job = data(api("POST", "/v1/query/jobs", {"query": "_index=main | stats count() as n "
                                                       "by user.name", "start": "all"}))
    from trailgrep.queryapi import service
    service.get(app).jobs.wait(job["job_id"], 10)
    result = data(api("GET", "/v1/query/jobs/%s" % job["job_id"]))["result"]
    assert sorted(result["rows"]) == [["bob", 10], ["carol", 10]]
    fields = data(api("GET", "/v1/indexes/main/fields?refresh=true"))
    names = dict((field["name"], field) for field in fields["fields"])
    assert [value["value"] for value in names["user.name"]["top"]] in (["bob", "carol"],
                                                                      ["carol", "bob"])
    shown = data(api("GET", "/v1/indexes/main"))
    assert shown["events"] == 20


def test_a_subquery_leaves_the_events_out_too(api):
    delete(api, ALICE)
    found = data(api("POST", "/v1/query", {
        "query": "_index=other user.name in {{ _index=main | stats count() by user.name }}",
        "start": "all", "limit": 100}))
    assert sorted(set(e["user"]["name"] for e in found["events"])) == ["bob", "carol"]


def test_the_filter_keeps_its_time_range_so_later_events_stay_visible(api, app, life, clock):
    delete(api, ALICE)
    clock.advance(120)
    app.engine.add("main", [{"_time": stamp(NOW + 60), "_id": "new-1",
                             "user": {"name": "alice"}}])
    # An event newer than the deletion is not part of it.
    assert count(api, "_index=main user.name=alice") == 1
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 1
    assert count(api, "_index=main user.name=alice") == 1


def test_matching_events_outside_the_time_range_survive_in_the_same_split(api, app, life):
    # The engine uses the time range of a delete task only to pick splits, and all of
    # these events are in one split. The range inside the delete query is what keeps the
    # deletion to the events its preview counted.
    app.engine.add("main", [{"_time": stamp(NOW + 3600), "_id": "ahead-1",
                             "user": {"name": "alice"}}])          # a clock that runs ahead
    made = delete(api, dict(ALICE, start="-10m"))
    assert made["count"] == 4                     # alice has ten events, four this recent
    assert made["engine_query"].endswith(" AND _time:[%d TO %d}" % (NOW - 600, NOW + 1))
    assert count(api, "_index=main user.name=alice") == 7
    assert app.engine.mature() == 4
    left = [e["_id"] for e in app.engine.events("main") if e["user"]["name"] == "alice"]
    assert len(left) == 7 and "ahead-1" in left
    assert life.tick()["deletions"]["applied"] == 1
    assert count(api, "_index=main user.name=alice") == 7 and count(api) == 27


def test_events_that_reach_the_index_late_get_a_further_task_and_stay_hidden(api, app, life):
    made = delete(api, ALICE)
    # An old event arrives after the task was made: the engine's task does not cover it.
    app.engine.add("main", [{"_time": stamp(NOW - 3600), "_id": "late-1",
                             "user": {"name": "alice"}}])
    assert count(api, "_index=main user.name=alice") == 0
    app.engine.mature()
    assert len([e for e in app.engine.events("main") if e["user"]["name"] == "alice"]) == 1
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    shown = data(api("GET", URL))["items"][0]
    assert shown["state"] == "pending" and shown["rounds"] == 2 and shown["opstamp"] == 2
    assert "1 matching events reached the index" in shown["note"]
    assert count(api, "_index=main user.name=alice") == 0
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 1
    assert not [e for e in app.engine.events("main") if e["user"]["name"] == "alice"]
    assert data(api("GET", URL))["items"][0]["id"] == made["id"]


def test_a_second_deletion_counts_only_what_is_still_visible(api):
    delete(api, ALICE)
    again = data(api("POST", URL, {"query": "user.name=alice or user.name=bob",
                                   "dry_run": True}))
    assert again["count"] == 10 and again["already_pending"] == 10
    delete(api, {"query": "user.name=alice or user.name=bob"})
    assert count(api) == 10
    assert [item["state"] for item in data(api("GET", URL))["items"]] == ["pending", "pending"]


def test_the_list_survives_a_restart(api, app):
    made = delete(api, ALICE)
    from trailgrep.lifecycle.service import Lifecycle
    fresh = Lifecycle(app)                      # what a new process would build
    assert [item["id"] for item in fresh.deletions.items()] == [made["id"]]
    assert fresh.deletions.exclusions(["main"]) == {
        "main": ('user.name=alice _time<"%s"' % stamp(NOW + 1),)}


def test_a_deleted_index_ends_its_deletions(api, app, life):
    delete(api, ALICE)
    app.engine.delete_index("main")
    assert life.tick()["deletions"]["applied"] == 1
    assert lifecycle.pending_exclusions(["main"], app=app) == []


def test_too_many_pending_deletions_are_refused(api, monkeypatch):
    from trailgrep.lifecycle import deletions
    monkeypatch.setattr(deletions, "MAX_PENDING", 1)
    delete(api, ALICE)
    preview = data(api("POST", URL, {"query": "user.name=bob", "dry_run": True}))
    response = api("POST", URL, {"query": "user.name=bob", "reason": "why",
                                 "confirm": preview["count"]})
    assert response.status == 409 and error(response)["code"] == "too_many_pending"


def test_a_task_the_engine_refuses_leaves_nothing_hidden(api, app, monkeypatch):
    from trailgrep.engine import EngineError

    # A refusal is an answer that says the engine did not start: 400 for a request it
    # cannot read. A 500 is not one (the engine may have removed some of the events), and
    # then they stay hidden: see test_lifecycle_faults.py.
    def refuse(self, name, query, start=None, end=None):
        raise EngineError("engine returned 400 for POST delete-tasks", status=400)
    monkeypatch.setattr(type(app.engine), "delete_matching", refuse)
    response = api("POST", URL, dict(ALICE, reason="why", confirm=10))
    assert response.status == 502
    shown = data(api("GET", URL))["items"][0]
    assert shown["state"] == "failed" and "did not take" in shown["note"]
    assert count(api) == 30


# --------------------------------------------------------------------------- copies


def test_copies_in_alerts_and_cases_are_counted_not_removed(api, app):
    sample = dict(make_events()[0])                     # main-0000, an event of alice
    app.store.create("alerts", {"title": "Sign-in from a new place", "status": "open",
                                "rule_id": "r1", "severity": "low", "samples": [sample]})
    app.store.create("cases", {"title": "Case 1", "status": "open", "pins": [
        {"kind": "event", "event": sample},
        {"kind": "event", "event": {"_id": "main-0001"}}]})    # an event of bob
    app.store.create("cases", {"title": "Case 2", "status": "open", "pins": []})
    preview = data(api("POST", URL, dict(ALICE, dry_run=True)))
    assert preview["copies"] == {"alerts": 1, "detections": 0, "cases": 1,
                                 "events_checked": 10, "complete": True}
    made = delete(api, ALICE)
    assert made["copies"]["alerts"] == 1 and made["copies"]["cases"] == 1
    assert app.store.count("alerts") == 1 and app.store.count("cases") == 2
    assert app.audit_log[-1]["detail"]["copies"] == {"alerts": 1, "detections": 0, "cases": 1}


# --------------------------------------------------------------------------- who may


def test_built_in_indexes_cannot_have_events_deleted(api, app):
    app.engine.add("audit", [{"_time": stamp(NOW - 5), "_type": "trailgrep:audit", "action": "x"}])
    response = api("POST", "/v1/indexes/_audit/deletions", {"query": "action=x",
                                                            "dry_run": True})
    assert response.status == 409 and error(response)["code"] == "builtin_index"


def test_an_unknown_index_is_not_found(api):
    assert api("POST", "/v1/indexes/nope/deletions", dict(ALICE, dry_run=True)).status == 404
    assert api("GET", "/v1/indexes/nope/deletions").status == 404


def test_deleting_needs_the_permission(api, app, user):
    analyst, admin = user("ann", "analyst"), user("root", "admin")
    for body in (dict(ALICE, dry_run=True), dict(ALICE, reason="why", confirm=10)):
        response = api("POST", URL, body, principal=analyst)
        assert response.status == 403, body
    assert api("GET", URL, principal=analyst).status == 200
    assert api("GET", URL, principal=user("ian", "ingest")).status == 403
    made = delete(api, ALICE, principal=admin)
    assert made["created_by"] == "root"
    assert app.audit_log[-1]["actor"]["id"]


def test_when_the_catalogue_has_events_delete_a_deletion_needs_it(api, app, user, router,
                                                                  monkeypatch):
    from trailgrep.api.routes import lifecycle as routes
    # Both permissions are in the catalogue, so the routes ask for them. A catalogue
    # without them would make the route ask for the permission that changes indexes.
    assert routes.needs("events:delete") == "events:delete"
    assert routes.needs("indexes:hold") == "indexes:hold"
    with monkeypatch.context() as without:
        without.setattr(routes, "PERMISSIONS", dict(
            (name, value) for name, value in routes.PERMISSIONS.items()
            if name not in ("events:delete", "indexes:hold")))
        assert routes.needs("events:delete") == "settings:write"
        assert routes.needs("indexes:hold") == "settings:write"
    writer = user("wes", permissions=["settings:write", "indexes:read", "query:run"])
    assert api("POST", URL, dict(ALICE, dry_run=True), principal=writer).status == 200
    response = api("POST", URL, dict(ALICE, reason="why", confirm=10), principal=writer)
    assert response.status == 403
    assert error(response)["needs"] == ["events:delete"]
    assert app.engine.delete_tasks("main") == []


# --------------------------------------------------------------------------- the hook


def test_exclusion_groups_for_whoever_runs_queries(api, app, life):
    assert lifecycle.exclusion_groups(["main", "other"], app=app) == [(["main", "other"], [])]
    assert lifecycle.pending_exclusions(["main", "other"], app=app) == []
    made = delete(api, {"query": "eventName=ConsoleLogin sourceIPAddress=198.51.100.2"})
    text = 'eventName=ConsoleLogin sourceIPAddress=198.51.100.2 _time<"%s"' % stamp(NOW + 1)
    assert lifecycle.pending_exclusions(["main"], app=app) == [text]
    assert lifecycle.pending_exclusions(["other"], app=app) == []
    # `other` holds events that match the same filter, and they were not deleted: the two
    # indexes must be searched apart.
    groups = lifecycle.exclusion_groups(["main", "other"], app=app)
    assert groups == [(["other"], []), (["main"], [text])]
    assert made["count"] == 8
    assert count(api, "*") == 36 - 8
    assert count(api, "_index=other eventName=ConsoleLogin") == 3


def test_a_filter_that_matches_nothing_elsewhere_is_applied_to_every_index(api, app, life):
    app.engine.add("main", [{"_time": stamp(NOW - 30), "_id": "leak-1",
                             "message": "key AKIAIOSFODNN7EXAMPLE was printed"}])
    delete(api, {"query": "AKIAIOSFODNN7EXAMPLE"})
    groups = lifecycle.exclusion_groups(["main", "other"], app=app)
    assert len(groups) == 1 and groups[0][0] == ["main", "other"] and len(groups[0][1]) == 1
    # One query, answered by the engine: no reading of events here.
    found = data(api("POST", "/v1/query", {"query": "* | stats count() as n", "start": "all"}))
    assert found["rows"] == [[36]] and found["meta"]["exact"] is True
    assert found["meta"]["pushdown"] is True


def test_a_query_with_a_subquery_over_indexes_that_must_be_read_apart_is_refused(api):
    delete(api, {"query": "eventName=ConsoleLogin"})
    response = api("POST", "/v1/query", {
        "query": "user.name in {{ eventName=GetObject | stats count() by user.name }}",
        "start": "all"})
    assert response.status == 400 and error(response)["code"] == "deletion_pending"
    assert "_index=" in error(response)["message"]
    named = api("POST", "/v1/query", {
        "query": "_index=main user.name in {{ _index=main eventName=GetObject "
                 "| stats count() by user.name }}", "start": "all"})
    assert named.status == 200


def test_once_the_server_applies_the_exclusions_the_query_api_does_not(api, app):
    delete(api, ALICE)
    app.applies_pending_exclusions = True          # what the scoped query layer will set
    assert count(api) == 30                        # FakeApp.query applies nothing itself


def test_the_weakest_profile_still_gets_exact_exclusions(api, app):
    assert app.engine.index_caps("main") == PROFILES["lean"]
    delete(api, ALICE)
    found = data(api("POST", "/v1/query", {"query": "_index=main | stats count() as n",
                                           "start": "all"}))
    assert found["meta"]["exact"] is True and found["meta"]["pushdown"] is True
