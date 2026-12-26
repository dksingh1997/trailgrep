"""What the case routes take: pins without a kind, `assignee` for `owner`, unknown
parameters and fields, and the metrics route."""

import hashlib
import json

from trailgrep.api import Router
from trailgrep.api.routes import cases as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.cases import service as case_service
from trailgrep.cases.evidence import canonical_json, event_sha256

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
DAY = 86400
EVENT = {"_time": "2026-12-21T10:00:00.000Z", "_type": "aws:cloudtrail", "_id": "e1",
         "ecs": {"event": {"action": "CreateAccessKey"}, "user": {"name": "alice"}}}


class Clock(object):
    def __init__(self, at=NOW):
        self.at = at

    def __call__(self):
        return self.at


def make(clock=None):
    clock = clock or Clock()
    app = FakeApp(now=clock)
    app.store.clock = clock
    app.services["cases"] = case_service.create(app)
    router = Router()
    routes.register(router)
    return app, router


def new_case(app, router, **body):
    body.setdefault("title", "Key created for deploy-bot")
    response = call(app, router, "POST", "/v1/cases", body)
    assert response.status == 201, response.json_body()
    return response.json_body()


def refusal(response, code="invalid_request"):
    assert response.status == 400, response.body
    error = response.json_body()["error"]
    assert error["code"] == code, error
    return error


# -- pins ------------------------------------------------------------------------------


def test_a_pin_without_a_kind_gets_the_kind_its_fields_give_away():
    app, router = make()
    app.engine.add("main", [EVENT])
    made = new_case(app, router)
    url = "/v1/cases/%s/pins" % made["id"]
    by_event = call(app, router, "POST", url, {"event": EVENT, "note": "The key."})
    assert by_event.status == 201, by_event.json_body()
    assert by_event.json_body()["kind"] == "event" and by_event.json_body()["event"] == EVENT
    by_id = call(app, router, "POST", url, {"event_id": "e1", "index": "main"})
    assert by_id.status == 201, by_id.json_body()
    assert by_id.json_body()["kind"] == "event" and by_id.json_body()["event_id"] == "e1"
    assert by_id.json_body()["event"]["ecs"]["user"]["name"] == "alice"
    by_query = call(app, router, "POST", url, {"query": "ecs.user.name=alice | count",
                                               "start": "-7d", "title": "Alice this week"})
    assert by_query.status == 201, by_query.json_body()
    assert by_query.json_body()["kind"] == "query"
    assert by_query.json_body()["query"] == "ecs.user.name=alice | count"
    saved = app.store.create("saved_queries", {"name": "Key changes",
                                               "query": "eventName=CreateAccessKey"})
    by_saved = call(app, router, "POST", url, {"saved_query_id": saved.id})
    assert by_saved.status == 201, by_saved.json_body()
    assert by_saved.json_body()["kind"] == "saved_query"
    page = call(app, router, "GET", "/v1/cases/" + made["id"]).json_body()
    assert [pin["kind"] for pin in page["pins"]] == ["event", "event", "query", "saved_query"]


def test_the_explicit_kind_still_works_and_decides():
    app, router = make()
    made = new_case(app, router)
    url = "/v1/cases/%s/pins" % made["id"]
    assert call(app, router, "POST", url, {"kind": "event", "event": EVENT}).status == 201
    assert call(app, router, "POST", url, {"kind": "query", "query": "x=1"}).status == 201
    # The kind that is named is the kind: a query pin needs a query.
    wrong = call(app, router, "POST", url, {"kind": "query", "event": EVENT})
    assert wrong.status == 400 and wrong.json_body()["error"]["field"] == "query"
    assert call(app, router, "POST", url, {"kind": "note", "query": "x=1"}).status == 400


def test_a_pin_that_gives_away_no_kind_or_two_is_refused_in_words():
    app, router = make()
    made = new_case(app, router)
    url = "/v1/cases/%s/pins" % made["id"]
    none = call(app, router, "POST", url, {"note": "just a thought"})
    assert none.status == 400 and none.json_body()["error"]["field"] == "kind"
    for word in ("event", "event_id", "query", "saved_query_id"):
        assert word in none.json_body()["error"]["message"]
    both = call(app, router, "POST", url, {"event": EVENT, "query": "x=1"})
    assert both.status == 400 and both.json_body()["error"]["field"] == "kind"
    assert "more than one kind (event, query)" in both.json_body()["error"]["message"]
    assert call(app, router, "GET", "/v1/cases/" + made["id"]).json_body()["pin_count"] == 0


def test_a_pinned_event_keeps_the_sha256_of_its_canonical_json():
    app, router = make()
    made = new_case(app, router)
    url = "/v1/cases/%s/pins" % made["id"]
    event = {"b": 1, "a": {"z": "é", "y": [1, 2.5, None, True]}, "_time": "2026-12-21T10:00:00Z"}
    pin = call(app, router, "POST", url, {"event": event}).json_body()
    canonical = '{"_time":"2026-12-21T10:00:00Z","a":{"y":[1,2.5,null,true],"z":"é"},"b":1}'
    assert canonical_json(event) == canonical
    assert pin["sha256"] == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert pin["sha256"] == event_sha256(event) and len(pin["sha256"]) == 64
    # The same event with its keys in another order is the same evidence.
    again = call(app, router, "POST", url, {"event": json.loads(json.dumps(event, sort_keys=True))})
    assert again.json_body()["sha256"] == pin["sha256"]
    other = call(app, router, "POST", url, {"event": dict(event, b=2)}).json_body()
    assert other["sha256"] != pin["sha256"]
    page = call(app, router, "GET", "/v1/cases/" + made["id"]).json_body()
    assert [item["sha256"] for item in page["pins"]] == [pin["sha256"], pin["sha256"],
                                                        other["sha256"]]
    assert "sha256" not in call(app, router, "POST", url, {"query": "x=1"}).json_body()
    stored = app.store.get("cases", made["id"]).body["pins"][0]
    assert stored["sha256"] == pin["sha256"] and stored["event"] == event
    exported = call(app, router, "GET", "/v1/cases/%s/export?format=json" % made["id"])
    assert json.loads(exported.json_body()["content"])["pins"][0]["sha256"] == pin["sha256"]


def test_a_pin_looked_up_by_id_is_hashed_as_it_is_stored():
    app, router = make()
    app.engine.add("main", [EVENT])
    made = new_case(app, router)
    pin = call(app, router, "POST", "/v1/cases/%s/pins" % made["id"],
               {"event_id": "e1"}).json_body()
    assert "_all" not in pin["event"] and pin["sha256"] == event_sha256(pin["event"])


# -- owner and assignee ------------------------------------------------------------------


def test_assignee_is_another_name_for_owner():
    app, router = make()
    made = new_case(app, router)
    url = "/v1/cases/" + made["id"]
    changed = call(app, router, "PATCH", url, {"assignee": "ben", "version": made["version"]})
    assert changed.status == 200, changed.json_body()
    body = changed.json_body()
    assert body["owner"] == "ben" and "assignee" not in body
    stored = app.store.get("cases", made["id"]).body
    assert stored["owner"] == "ben" and "assignee" not in stored
    assert [entry["text"] for entry in body["timeline"]][-1] == "Owner changed from none to ben"
    same = call(app, router, "PATCH", url, {"assignee": "cara", "owner": "cara"})
    assert same.status == 200 and same.json_body()["owner"] == "cara"
    error = refusal(call(app, router, "PATCH", url, {"assignee": "dan", "owner": "eve"}))
    assert error["field"] == "assignee" and error["accepted"] == ["owner", "assignee"]
    assert call(app, router, "GET", url).json_body()["owner"] == "cara"
    cleared = call(app, router, "PATCH", url, {"assignee": None})
    assert cleared.status == 200 and cleared.json_body()["owner"] is None
    born = new_case(app, router, title="Second", assignee="fay")
    assert born["owner"] == "fay"
    listed = call(app, router, "GET", "/v1/cases?assignee=fay").json_body()
    assert [item["id"] for item in listed["items"]] == [born["id"]] and listed["total"] == 1
    assert listed == call(app, router, "GET", "/v1/cases?owner=fay").json_body()
    error = refusal(call(app, router, "GET", "/v1/cases?owner=fay&assignee=ben"))
    assert error["field"] == "assignee"


def test_the_manager_takes_assignee_too():
    app, _ = make()
    cases = app.services["cases"]
    record = cases.create({"title": "By hand", "assignee": "ana"})
    assert record.body["owner"] == "ana" and "assignee" not in record.body
    record = cases.update(record.id, {"assignee": "ben"})
    assert record.body["owner"] == "ben"


# -- unknown parameters and fields -------------------------------------------------------


def test_an_unknown_query_parameter_is_refused_and_named_on_every_route():
    app, router = make()
    alert = app.store.create("alerts", {"rule_id": "r", "title": "Key created"})
    made = new_case(app, router)
    other = new_case(app, router, title="Other")
    base = "/v1/cases/" + made["id"]
    note = call(app, router, "POST", base + "/notes", {"text": "n"}).json_body()
    task = call(app, router, "POST", base + "/tasks", {"text": "t"}).json_body()
    pin = call(app, router, "POST", base + "/pins", {"query": "x=1"}).json_body()
    call(app, router, "POST", base + "/alerts", {"alerts": [alert.id]})
    listing = ["status", "severity", "owner", "assignee", "tag", "q", "alert_id", "limit",
               "cursor"]
    checks = (
        ("GET", "/v1/cases?state=open", None, "state", listing),
        ("GET", "/v1/cases?status=open&page=2", None, "page", listing),
        ("POST", "/v1/cases?dry_run=1", {"title": "x"}, "dry_run", []),
        ("GET", "/v1/cases/metrics?since=-7d", None, "since", ["start", "end"]),
        ("GET", base + "?expand=notes", None, "expand", []),
        ("PATCH", base + "?force=1", {"title": "y"}, "force", []),
        ("DELETE", base + "?force=1", None, "force", []),
        ("POST", base + "/alerts?replace=1", {"alerts": [alert.id]}, "replace", []),
        ("DELETE", base + "/alerts/" + alert.id + "?force=1", None, "force", []),
        ("GET", base + "/suggestions?hours=24", None, "hours", ["window", "limit"]),
        ("POST", base + "/notes?pin=1", {"text": "x"}, "pin", []),
        ("PATCH", base + "/notes/" + note["id"] + "?silent=1", {"text": "x"}, "silent", []),
        ("DELETE", base + "/notes/" + note["id"] + "?force=1", None, "force", []),
        ("POST", base + "/tasks?done=1", {"text": "x"}, "done", []),
        ("PATCH", base + "/tasks/" + task["id"] + "?done=1", {"done": True}, "done", []),
        ("DELETE", base + "/tasks/" + task["id"] + "?force=1", None, "force", []),
        ("POST", base + "/pins?kind=query", {"query": "x=1"}, "kind", []),
        ("DELETE", base + "/pins/" + pin["id"] + "?force=1", None, "force", []),
        ("GET", base + "/timeline?order=desc", None, "order", []),
        ("GET", base + "/export?fmt=json", None, "fmt", ["format", "download"]),
        ("POST", base + "/merge?source=" + other["id"], {"source": other["id"]}, "source", []),
    )
    # Every route of the module is in the list above.
    covered = set()
    for method, url, _, _, _ in checks:
        route, _ = router.match(method, url.split("?")[0])
        covered.add((route.method, route.pattern))
    assert covered == {(route.method, route.pattern) for route in router.routes()}
    for method, url, body, name, accepted in checks:
        error = refusal(call(app, router, method, url, body))
        assert error["field"] == name and error["accepted"] == accepted, url
        assert error["message"].startswith("%s is not a query parameter of this route" % name)
        for known in accepted:
            assert known in error["message"], url
    # Nothing was changed by the refused requests.
    page = call(app, router, "GET", base).json_body()
    assert page["title"] == made["title"] and page["note_count"] == 1
    assert page["task_count"] == 1 and page["tasks_done"] == 0 and page["pin_count"] == 1
    assert page["alert_ids"] == [alert.id] and page["merged_from"] == []
    assert call(app, router, "GET", "/v1/cases").json_body()["total"] == 2


def test_an_unknown_body_field_is_refused_and_named():
    app, router = make()
    alert = app.store.create("alerts", {"rule_id": "r", "title": "Key created"})
    made = new_case(app, router)
    other = new_case(app, router, title="Other")
    base = "/v1/cases/" + made["id"]
    note = call(app, router, "POST", base + "/notes", {"text": "n"}).json_body()
    task = call(app, router, "POST", base + "/tasks", {"text": "t"}).json_body()
    case_fields = ["title", "description", "severity", "owner", "assignee", "status",
                   "resolution", "tags"]
    checks = (
        ("POST", "/v1/cases", {"title": "x", "priority": "p1"}, "priority",
         case_fields + ["alerts"]),
        ("PATCH", base, {"state": "resolved"}, "state", case_fields + ["version"]),
        ("PATCH", base, {"title": "x", "notes": []}, "notes", case_fields + ["version"]),
        ("POST", base + "/alerts", {"alerts": [alert.id], "note": "x"}, "note",
         ["alerts", "alert_ids", "alert_id"]),
        ("POST", base + "/notes", {"text": "x", "author": "eve"}, "author", ["text"]),
        ("PATCH", base + "/notes/" + note["id"], {"body": "x"}, "body", ["text"]),
        ("POST", base + "/tasks", {"text": "x", "owner": "ben"}, "owner",
         ["text", "title", "assignee", "done"]),
        ("PATCH", base + "/tasks/" + task["id"], {"complete": True}, "complete",
         ["text", "title", "assignee", "done"]),
        ("POST", base + "/pins", {"query": "x=1", "label": "x"}, "label",
         ["kind", "event", "event_id", "index", "origin", "note", "title", "query", "start",
          "end", "saved_query_id"]),
        ("POST", base + "/merge", {"source": other["id"], "keep": True}, "keep",
         ["source", "source_id"]),
    )
    for method, url, body, name, accepted in checks:
        error = refusal(call(app, router, method, url, body))
        assert error["field"] == name and error["accepted"] == accepted, (url, name)
        assert error["message"].startswith("%s is not a field of this request" % name)
    page = call(app, router, "GET", base).json_body()
    assert page["title"] == made["title"] and page["status"] == "open"
    assert page["note_count"] == 1 and page["task_count"] == 1 and page["pin_count"] == 0
    assert page["alert_ids"] == [] and page["merged_from"] == []


# -- metrics -----------------------------------------------------------------------------


def metrics_app():
    """Seven cases over three weeks. Times are days before NOW:

        opened  resolved  owner  severity  resolution
        A  -20     -19     ana    high      False positive
        B  -10      -9     ana    low       false  positive     (1 day)
        C   -8      -4     ben    medium    Key revoked         (4 days)
        D   -6      -5.5   ben    high      Key revoked         (12 hours)
        E   -3      open   ana    critical
        F   -2      in progress, nobody, high
        G   -1      merged into E
    """
    clock = Clock(NOW - 20 * DAY)
    app, router = make(clock)
    made = {}

    def open_at(name, days, **body):
        clock.at = NOW - days * DAY
        made[name] = new_case(app, router, title="Case " + name, **body)

    def resolve_at(name, days, resolution):
        clock.at = NOW - days * DAY
        response = call(app, router, "PATCH", "/v1/cases/" + made[name]["id"],
                        {"status": "resolved", "resolution": resolution})
        assert response.status == 200, response.json_body()

    open_at("A", 20, owner="ana", severity="high")
    resolve_at("A", 19, "False positive")
    open_at("B", 10, owner="ana", severity="low")
    resolve_at("B", 9, "false  positive")
    open_at("C", 8, owner="ben", severity="medium")
    open_at("D", 6, owner="ben", severity="high")
    resolve_at("D", 5.5, "Key revoked")
    resolve_at("C", 4, "Key revoked")
    open_at("E", 3, owner="ana", severity="critical")
    open_at("F", 2, severity="high")
    clock.at = NOW - 2 * DAY + 60
    call(app, router, "PATCH", "/v1/cases/" + made["F"]["id"], {"status": "in_progress"})
    open_at("G", 1, owner="ben", severity="low")
    clock.at = NOW - 1 * DAY + 60
    merged = call(app, router, "POST", "/v1/cases/%s/merge" % made["E"]["id"],
                  {"source": made["G"]["id"]})
    assert merged.status == 200, merged.json_body()
    clock.at = NOW
    return app, router, made


def test_metrics_over_the_default_period():
    app, router, made = metrics_app()
    response = call(app, router, "GET", "/v1/cases/metrics")
    assert response.status == 200, response.json_body()
    body = response.json_body()
    assert set(body) == {"window", "cases", "merged", "opened", "resolved", "open_now",
                         "time_to_resolve", "by_owner", "by_resolution", "other_resolutions",
                         "partial", "note"}
    assert body["window"] == {"start": "2026-11-21T12:00:01Z", "end": "2026-12-21T12:00:01Z"}
    # G was merged into E: it is a pointer, not a seventh investigation.
    assert body["cases"] == 6 and body["merged"] == 1
    assert body["opened"] == 6 and body["resolved"] == 4
    assert body["open_now"] == {
        "total": 2, "by_status": {"open": 1, "in_progress": 1},
        "by_severity": {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}}
    # Durations: 12 hours, 1 day, 1 day, 4 days. Median is the mean of the middle two;
    # the 90th percentile is the fourth of four.
    assert body["time_to_resolve"] == {"cases": 4, "median_seconds": DAY,
                                       "p90_seconds": 4 * DAY}
    assert body["by_owner"] == [
        {"owner": "ana", "opened": 3, "resolved": 2, "open_now": 1,
         "median_seconds_to_resolve": DAY},
        {"owner": None, "opened": 1, "resolved": 0, "open_now": 1,
         "median_seconds_to_resolve": None},
        {"owner": "ben", "opened": 2, "resolved": 2, "open_now": 0,
         "median_seconds_to_resolve": int(2.25 * DAY)}]
    # The same sentence in another case or spacing is the same resolution; it is shown
    # as the newest case wrote it.
    assert body["by_resolution"] == [{"resolution": "false positive", "cases": 2},
                                     {"resolution": "Key revoked", "cases": 2}]
    assert body["other_resolutions"] == 0
    assert body["partial"] is False and body["note"] is None


def test_metrics_for_a_period_count_what_was_opened_and_resolved_in_it():
    app, router, made = metrics_app()
    body = call(app, router, "GET", "/v1/cases/metrics?start=-7d").json_body()
    assert body["opened"] == 3 and body["resolved"] == 2          # D, E, F opened; C, D resolved
    assert body["time_to_resolve"] == {"cases": 2, "median_seconds": int(2.25 * DAY),
                                       "p90_seconds": 4 * DAY}
    assert body["open_now"]["total"] == 2                         # open now is about now
    assert body["by_resolution"] == [{"resolution": "Key revoked", "cases": 2}]
    week = call(app, router, "GET", "/v1/cases/metrics?start=2026-12-01T00:00:00Z"
                                    "&end=2026-12-12T00:00:00Z").json_body()
    assert week["window"] == {"start": "2026-12-01T00:00:00Z", "end": "2026-12-12T00:00:00Z"}
    assert week["opened"] == 2 and week["resolved"] == 1          # A, B opened; A resolved
    assert week["time_to_resolve"]["median_seconds"] == DAY
    assert call(app, router, "GET", "/v1/cases/metrics?start=all").json_body()["opened"] == 6
    quiet = call(app, router, "GET", "/v1/cases/metrics?start=-1h").json_body()
    assert quiet["opened"] == 0 and quiet["resolved"] == 0 and quiet["by_resolution"] == []
    assert quiet["time_to_resolve"] == {"cases": 0, "median_seconds": None, "p90_seconds": None}
    error = refusal(call(app, router, "GET", "/v1/cases/metrics?start=lately"))
    assert error["field"] == "start"
    error = refusal(call(app, router, "GET", "/v1/cases/metrics?start=-1d&end=-2d"))
    assert error["field"] == "start"


def test_metrics_is_a_route_of_its_own_and_needs_cases_read():
    app, router, made = metrics_app()
    # `metrics` is not read as a case id.
    assert call(app, router, "GET", "/v1/cases/metrics").status == 200
    assert call(app, router, "GET", "/v1/cases/nothing").status == 404
    record = app.auth.create_user("pusher", roles=["ingest"])
    ingest = Principal("user", user_id=record.id, username="pusher")
    refused = call(app, router, "GET", "/v1/cases/metrics", principal=ingest)
    assert refused.status == 403 and refused.json_body()["error"]["needs"] == ["cases:read"]


def test_metrics_of_no_cases_is_zeros():
    app, router = make()
    body = call(app, router, "GET", "/v1/cases/metrics").json_body()
    assert body["cases"] == 0 and body["opened"] == 0 and body["resolved"] == 0
    assert body["open_now"]["total"] == 0 and body["by_owner"] == []
    assert body["time_to_resolve"] == {"cases": 0, "median_seconds": None, "p90_seconds": None}


def test_metrics_say_when_not_every_case_was_read(monkeypatch):
    app, router = make()
    for number in range(3):
        new_case(app, router, title="Case %d" % number)
    monkeypatch.setattr(routes, "METRICS_SCAN", 2)
    real = app.services["cases"].list

    def two_at_a_time(**criteria):
        return real(**dict(criteria, limit=2))

    monkeypatch.setattr(app.services["cases"], "list", two_at_a_time)
    body = call(app, router, "GET", "/v1/cases/metrics").json_body()
    assert body["cases"] == 2 and body["partial"] is True
    assert body["note"] == ("Only the newest 2 cases were read; older cases are not in these "
                            "figures.")
