"""The entity routes: success shapes, refusals, and that queries run as the caller."""

import urllib.parse

from trailgrep.api import Router
from trailgrep.api.routes import entities as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.entities import service as entity_service

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
ITEM_KEYS = {"kind", "value", "first_seen_at", "last_seen_at", "sources", "alerts_7d",
             "events_7d", "events", "watched", "tags", "notes", "events_exact", "risk"}
NO_RISK = {"score": 0, "level": "none", "reasons": [], "alerts": 0,
           "window": {"start": "2026-12-14T12:00:00Z", "end": "2026-12-21T12:00:00Z",
                      "days": 7}, "partial": False}
PAGE_KEYS = {
    "kind", "value", "window", "first_seen_at", "first_seen_precision", "last_seen_at",
    "last_seen_precision", "first_seen_ever", "first_seen_ever_precision",
    "first_seen_ever_note", "last_seen_before_window", "last_seen_before_window_precision",
    "earlier_window", "events", "events_7d", "alerts_7d", "alerts_7d_by_severity",
    "alerts_open", "sources", "activity", "activity_span_seconds", "related",
    "related_sample", "partial", "partial_notes", "lookups", "enrichment", "query", "alerts",
    "cases", "notes", "tags", "watched", "updated_at", "hidden", "risk"}


def make():
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", [
        {"_time": "2026-12-20T10:00:01.000Z", "_type": "aws:cloudtrail", "_id": "a1",
         "ecs": {"user": {"name": "alice", "email": "alice@example.com"},
                 "source": {"ip": "198.51.100.7"},
                 "event": {"action": "CreateAccessKey", "outcome": "success"}}},
        {"_time": "2026-12-20T11:00:00.000Z", "_type": "okta:system", "_id": "a2",
         "ecs": {"user": {"name": "alice"}, "source": {"ip": "198.51.100.7"},
                 "event": {"action": "user.session.start", "outcome": "success"}}},
        {"_time": "2026-12-20T12:00:00.000Z", "_type": "okta:system", "_id": "a3",
         "ecs": {"user": {"name": "arn:aws:iam::111122223333:user/dev ops"},
                 "source": {"ip": "203.0.113.9"}}},
    ])
    app.services["entities"] = entity_service.create(app)
    router = Router()
    routes.register(router)
    return app, router


def user(app, name, roles):
    record = app.auth.create_user(name, roles=roles)
    return Principal("user", user_id=record.id, username=name)


def test_search_returns_items_with_the_list_shape():
    app, router = make()
    response = call(app, router, "GET", "/v1/entities?kind=ip&q=198.51")
    assert response.status == 200
    body = response.json_body()
    assert set(body) == {"items", "total", "next", "window", "sampled_events", "partial",
                         "notes", "sort", "capped", "queries", "min_risk"}
    assert body["sort"] == "events" and body["capped"] == [] and body["partial"] is False
    assert body["min_risk"] == 0
    assert body["next"] is None and body["total"] == 1
    assert body["items"] == [{
        "kind": "ip", "value": "198.51.100.7", "first_seen_at": "2026-12-20T10:00:01Z",
        "last_seen_at": "2026-12-20T11:00:00Z",
        "sources": ["aws:cloudtrail", "okta:system"], "alerts_7d": 0, "events_7d": 2,
        "events": 2, "watched": False, "tags": [], "notes": 0, "events_exact": True,
        "risk": NO_RISK}]
    app.store.create("alerts", {"rule_id": "r1", "title": "Spray",
                                "group": {"ecs.source.ip": "198.51.100.7"}})
    app.store.create("alerts", {"rule_id": "r1", "title": "Other",
                                "group": {"ecs.source.ip": "203.0.113.9"}})
    body = call(app, router, "GET", "/v1/entities?kind=ip").json_body()
    assert body["total"] == 2 and all(set(item) == ITEM_KEYS for item in body["items"])
    assert [(item["value"], item["alerts_7d"]) for item in body["items"]] == [
        ("198.51.100.7", 1), ("203.0.113.9", 1)]
    assert call(app, router, "GET", "/v1/entities?kind=ip&limit=1").json_body()["total"] == 2
    assert call(app, router, "GET", "/v1/entities?kind=planet").status == 400
    assert call(app, router, "GET", "/v1/entities?limit=0").status == 400
    assert call(app, router, "GET", "/v1/entities?start=nonsense").status == 400


def test_resolve_names_the_kind():
    app, router = make()
    body = call(app, router, "GET", "/v1/entities/resolve?q=198.51.100.7").json_body()
    assert body["kind"] == "ip" and body["value"] == "198.51.100.7"
    assert body["candidates"][0]["reason"] == "an IPv4 address"
    body = call(app, router, "GET", "/v1/entities/resolve?q=web.example.com").json_body()
    assert [c["kind"] for c in body["candidates"]] == ["domain", "host"]
    body = call(app, router, "GET", "/v1/entities/resolve").json_body()
    assert body["kind"] is None and body["candidates"] == []


def test_entity_page_shape():
    app, router = make()
    response = call(app, router, "GET", "/v1/entities/user/alice")
    assert response.status == 200
    body = response.json_body()
    assert set(body) == PAGE_KEYS
    assert body["events"] == 2 and body["kind"] == "user" and body["value"] == "alice"
    assert body["events_7d"] == 2 and body["alerts_7d"] == 0 and body["alerts_open"] == 0
    assert body["alerts_7d_by_severity"] == {"critical": 0, "high": 0, "medium": 0, "low": 0,
                                             "info": 0}
    assert body["first_seen_at"] == "2026-12-20T10:00:01Z"
    assert body["last_seen_at"] == "2026-12-20T11:00:00Z"
    assert body["first_seen_precision"] == "exact" and body["last_seen_precision"] == "exact"
    assert body["first_seen_ever"] == "2026-12-20T10:00:01Z"
    assert body["first_seen_ever_precision"] == "exact" and body["first_seen_ever_note"] is None
    assert body["last_seen_before_window"] is None and body["earlier_window"] is None
    assert body["partial"] is False and body["partial_notes"] == {}
    assert body["related_sample"] == {"events": 2, "matched": 2, "partial": False, "note": None}
    assert body["sources"] == [
        {"type": "aws:cloudtrail", "events": 1, "first_seen_at": "2026-12-20T10:00:01Z",
         "first_seen_precision": "exact", "last_seen_at": "2026-12-20T10:00:01Z",
         "last_seen_precision": "exact"},
        {"type": "okta:system", "events": 1, "first_seen_at": "2026-12-20T11:00:00Z",
         "first_seen_precision": "exact", "last_seen_at": "2026-12-20T11:00:00Z",
         "last_seen_precision": "exact"}]
    assert body["activity_span_seconds"] == 86400 and len(body["activity"]) == 31
    assert body["activity"][-2] == {"t": "2026-12-20T00:00:00Z", "events": 2,
                                    "sources": {"aws:cloudtrail": 1, "okta:system": 1}}
    assert body["activity"][-1] == {"t": "2026-12-21T00:00:00Z", "events": 0, "sources": {}}
    assert body["related"] == [
        {"kind": "user", "value": "alice@example.com", "events": 1,
         "last_seen_at": "2026-12-20T10:00:01Z", "roles": ["actor"]},
        {"kind": "ip", "value": "198.51.100.7", "events": 2,
         "last_seen_at": "2026-12-20T11:00:00Z", "roles": ["source"]}]
    assert body["lookups"] == {"geoip": None, "intel": []}
    assert body["alerts"] == [] and body["cases"] == [] and body["notes"] == []


def test_entity_page_for_a_short_window_counts_per_hour_and_lists_alerts_and_cases():
    app, router = make()
    alert = app.store.create("alerts", {"rule_id": "r1", "title": "Spray", "severity": "high",
                                        "group": {"ecs.source.ip": "198.51.100.7"}})
    case = app.store.create("cases", {"title": "Spray from one address", "status": "in_progress",
                                      "alerts": [alert.id]})
    app.services["lookups"] = {
        "geoip_city": [{"network": "198.51.100.0/24", "country_code": "nl", "city": "Example",
                        "asn": "AS64500", "as_name": "Example Hosting"}],
        "tor_exit_nodes": [{"ip": "198.51.100.7", "first_listed": "2026-12-12T12:00:00Z",
                            "confidence": "high"}]}
    body = call(app, router, "GET", "/v1/entities/ip/198.51.100.7?start=-24h&end=now").json_body()
    assert body["activity_span_seconds"] == 3600
    assert [point["t"] for point in body["activity"]][:2] == ["2026-12-20T12:00:00Z",
                                                              "2026-12-20T13:00:00Z"]
    assert len(body["activity"]) == 24 and body["events"] == 0 and body["events_7d"] == 2
    assert body["alerts_7d"] == 1
    assert [set(item) >= {"id", "title", "severity", "status", "created_at"}
            for item in body["alerts"]] == [True]
    assert body["alerts"][0]["id"] == alert.id and body["alerts"][0]["severity"] == "high"
    assert body["cases"] == [{"id": case.id, "title": "Spray from one address",
                              "status": "in_progress", "severity": None,
                              "reason": "1 linked alert about it"}]
    assert body["lookups"]["geoip"] == {
        "country_iso_code": "NL", "country_name": None, "city": "Example", "asn": 64500,
        "as_org": "Example Hosting", "table": "geoip_city"}
    assert body["lookups"]["intel"] == [{
        "feed": "tor_exit_nodes", "match": "198.51.100.7",
        "first_listed_at": "2026-12-12T12:00:00Z", "last_seen_at": None, "confidence": "high",
        "source": None, "type": None}]
    assert body["enrichment"]["ip"]["scope"] == "documentation"


def test_value_with_slash_space_and_quotes_travels_in_the_path():
    app, router = make()
    value = "arn:aws:iam::111122223333:user/dev ops"
    path = "/v1/entities/user/" + urllib.parse.quote(value, safe="")
    body = call(app, router, "GET", path).json_body()
    assert body["value"] == value and body["events"] == 1
    hostile = 'x" or * | stats count() "'
    path = "/v1/entities/user/" + urllib.parse.quote(hostile, safe="")
    response = call(app, router, "GET", path)
    assert response.status == 200 and response.json_body()["events"] == 0
    assert call(app, router, "GET", path + "/timeline").json_body()["items"] == []
    assert call(app, router, "GET", "/v1/entities/planet/mars").status == 400
    assert call(app, router, "GET", "/v1/entities/user/%20").status == 400


def test_timeline_shape_and_paging():
    app, router = make()
    first = call(app, router, "GET", "/v1/entities/ip/198.51.100.7/timeline?limit=1").json_body()
    assert set(first) == {"kind", "value", "items", "total", "next", "window", "partial",
                          "note"}
    assert first["total"] == 2 and first["partial"] is False and first["note"] is None
    assert first["items"] == [{
        "time": "2026-12-20T11:00:00Z", "source_type": "okta:system",
        "action": "user.session.start", "outcome": "success",
        "summary": "user.session.start by alice", "event_id": "a2", "index": "main",
        "role": "source", "entities": [{"kind": "user", "value": "alice", "role": "actor"}],
        "line": "2026-12-20T11:00:00Z okta:system user.session.start success user=alice"}]
    assert first["next"]
    second = call(app, router, "GET", "/v1/entities/ip/198.51.100.7/timeline?limit=1&cursor="
                  + first["next"]).json_body()
    assert [item["event_id"] for item in second["items"]] == ["a1"] and second["next"] is None
    assert second["total"] == 2
    whole = call(app, router, "GET", "/v1/entities/ip/198.51.100.7/timeline").json_body()
    assert whole["total"] == 2 and whole["next"] is None
    assert [item["summary"] for item in whole["items"]] == [
        "user.session.start by alice", "CreateAccessKey by alice"]
    bare = call(app, router, "GET", "/v1/entities/ip/203.0.113.9/timeline").json_body()
    assert [item["summary"] for item in bare["items"]] == [
        "okta:system event by arn:aws:iam::111122223333:user/dev ops"]
    assert call(app, router, "GET",
                "/v1/entities/ip/198.51.100.7/timeline?cursor=zzz").status == 400


def test_notes_tags_and_watchlist_routes():
    app, router = make()
    response = call(app, router, "POST", "/v1/entities/ip/198.51.100.7/notes",
                    {"text": "Belongs to the VPN provider"})
    assert response.status == 201
    note = response.json_body()
    assert set(note) == {"id", "at", "author", "text"}
    assert note["text"] == "Belongs to the VPN provider" and note["author"] == "system"
    assert note["at"] == "2026-12-21T12:00:00.000000Z"
    response = call(app, router, "PATCH", "/v1/entities/ip/198.51.100.7",
                    {"watched": True, "tags": ["vpn"]})
    assert response.status == 200
    assert response.json_body()["watched"] is True and response.json_body()["tags"] == ["vpn"]
    page = call(app, router, "GET", "/v1/entities/ip/198.51.100.7").json_body()
    assert page["notes"] == [note] and page["watched"] is True
    listed = call(app, router, "GET", "/v1/entities?watched=true").json_body()
    assert set(listed) == {"items", "total", "next"} and listed["total"] == 1
    assert [(item["kind"], item["value"]) for item in listed["items"]] == [("ip", "198.51.100.7")]
    assert set(listed["items"][0]) == ITEM_KEYS and listed["items"][0]["tags"] == ["vpn"]
    assert listed["items"][0]["events"] is None and listed["items"][0]["events_7d"] is None
    assert call(app, router, "POST", "/v1/entities/ip/198.51.100.7/notes", {}).status == 400
    assert call(app, router, "PATCH", "/v1/entities/ip/198.51.100.7", {"x": 1}).status == 400
    gone = call(app, router, "DELETE", "/v1/entities/ip/198.51.100.7/notes/" + note["id"])
    assert gone.status == 200 and gone.json_body() == {"deleted": True, "id": note["id"]}
    assert call(app, router, "DELETE",
                "/v1/entities/ip/198.51.100.7/notes/" + note["id"]).status == 404


def test_reading_is_refused_without_entities_read():
    app, router = make()
    ingest = user(app, "pusher", ["ingest"])
    for url in ("/v1/entities?q=a", "/v1/entities/resolve?q=a", "/v1/entities/user/alice",
                "/v1/entities/user/alice/timeline"):
        response = call(app, router, "GET", url, principal=ingest)
        assert response.status == 403, url
        assert response.json_body()["error"]["needs"] == ["entities:read"]


def test_writing_needs_cases_write():
    app, router = make()
    reader = user(app, "rita", ["reader"])
    assert call(app, router, "GET", "/v1/entities/user/alice", principal=reader).status == 200
    refused = call(app, router, "POST", "/v1/entities/user/alice/notes", {"text": "x"},
                   principal=reader)
    assert refused.status == 403 and refused.json_body()["error"]["needs"] == ["cases:write"]
    assert call(app, router, "PATCH", "/v1/entities/user/alice", {"watched": True},
                principal=reader).status == 403
    analyst = user(app, "ana", ["analyst"])
    made = call(app, router, "POST", "/v1/entities/user/alice/notes", {"text": "x"},
                principal=analyst)
    assert made.status == 201 and made.json_body()["author"] == "ana"


def test_a_caller_without_cases_read_gets_the_page_without_notes():
    app, router = make()
    app.store.create("roles", {"name": "entities-only", "permissions": ["entities:read"],
                               "indexes": ["*"]})
    limited = user(app, "lee", ["entities-only"])
    call(app, router, "POST", "/v1/entities/user/alice/notes", {"text": "secret"})
    body = call(app, router, "GET", "/v1/entities/user/alice", principal=limited).json_body()
    assert body["notes"] is None and body["cases"] is None and body["alerts"] is None
    assert body["hidden"] == ["alerts", "cases", "notes"] and body["events"] == 2
    assert body["alerts_7d"] is None
    assert call(app, router, "GET", "/v1/entities?watched=true", principal=limited).status == 403
    found = call(app, router, "GET", "/v1/entities?kind=user", principal=limited).json_body()
    assert all(item["notes"] == 0 and item["alerts_7d"] is None for item in found["items"])


def test_queries_run_as_the_caller_and_skip_masked_fields():
    app, router = make()
    app.store.create("roles", {"name": "no-email", "permissions": ["entities:read"],
                               "indexes": ["*"], "masked_fields": ["ecs.user.email"]})
    masked = user(app, "max", ["no-email"])
    seen = []
    real = app.query

    def spy(request, text, **kwargs):
        seen.append((request.principal.username, text, kwargs.get("limit")))
        return real(request, text, **kwargs)

    app.query = spy
    assert call(app, router, "GET", "/v1/entities/user/alice", principal=masked).status == 200
    assert len(seen) == 5 and all(who == "max" for who, _, _ in seen)
    assert all("ecs.user.email" not in text and "ecs.user.name" in text for _, text, _ in seen)
    seen[:] = []
    assert call(app, router, "GET", "/v1/entities?q=ali", principal=masked).status == 200
    # one aggregation per field the caller may name, after one that asks whether the
    # engine aggregates for a role with masks: the masked field is not read at all
    assert len(seen) == 22 and seen[0][1] == seen[1][1]
    del seen[0]
    assert all(who == "max" for who, _, _ in seen)
    assert all(limit == 10000 for _, _, limit in seen)
    assert all("ecs.user.email" not in text and " | stats count() as events" in text
               for _, text, _ in seen)
    assert sorted(text.rsplit(" by ", 1)[1] for _, text, _ in seen if " by ecs.user." in text) == [
        "ecs.user.access_key.id, _type", "ecs.user.id, _type", "ecs.user.name, _type",
        "ecs.user.target.name, _type"]
    app.store.create("roles", {"name": "no-ips", "permissions": ["entities:read"],
                               "indexes": ["*"], "masked_fields": ["ecs.source", "ecs.destination"]})
    blind = user(app, "bo", ["no-ips"])
    refused = call(app, router, "GET", "/v1/entities/ip/198.51.100.7", principal=blind)
    assert refused.status == 403 and refused.json_body()["error"]["code"] == "forbidden"


def test_missing_service_is_503():
    app, router = make()
    del app.services["entities"]
    response = call(app, router, "GET", "/v1/entities/user/alice")
    assert response.status == 503
    assert response.json_body()["error"]["code"] == "service_unavailable"


# -- parameters ------------------------------------------------------------------------


def refusal(response):
    assert response.status == 400, response.body
    error = response.json_body()["error"]
    assert error["code"] == "invalid_request"
    return error


def test_resolve_takes_value_as_another_name_for_q():
    app, router = make()
    body = call(app, router, "GET", "/v1/entities/resolve?value=198.51.100.7").json_body()
    assert body["q"] == "198.51.100.7" and body["kind"] == "ip"
    assert body["value"] == "198.51.100.7" and body["candidates"][0]["kind"] == "ip"
    assert body == call(app, router, "GET", "/v1/entities/resolve?q=198.51.100.7").json_body()
    same = call(app, router, "GET", "/v1/entities/resolve?q=alice&value=alice")
    assert same.status == 200 and same.json_body()["kind"] == "user"
    error = refusal(call(app, router, "GET", "/v1/entities/resolve?q=alice&value=bob"))
    assert error["field"] == "value"


def test_an_unknown_query_parameter_is_refused_and_named_on_every_route():
    app, router = make()
    routes_and_names = (
        ("GET", "/v1/entities/resolve?text=198.51.100.7", "text", ["q", "value"]),
        ("GET", "/v1/entities?query=alice", "query",
         ["kind", "q", "watched", "start", "end", "limit", "sort", "cursor", "min_risk"]),
        ("GET", "/v1/entities?q=alice&from=-7d", "from",
         ["kind", "q", "watched", "start", "end", "limit", "sort", "cursor", "min_risk"]),
        ("GET", "/v1/entities/user/alice?since=-7d", "since", ["start", "end"]),
        ("GET", "/v1/entities/user/alice?limit=5", "limit", ["start", "end"]),
        ("GET", "/v1/entities/user/alice/timeline?page=2", "page",
         ["start", "end", "limit", "cursor"]),
        ("PATCH", "/v1/entities/user/alice?force=1", "force", []),
        ("POST", "/v1/entities/user/alice/notes?draft=1", "draft", []),
        ("DELETE", "/v1/entities/user/alice/notes/note_x?force=1", "force", []),
    )
    for method, url, name, accepted in routes_and_names:
        body = {"watched": True} if method == "PATCH" else (
            {"text": "x"} if method == "POST" else None)
        error = refusal(call(app, router, method, url, body))
        assert error["field"] == name and error["accepted"] == accepted, url
        assert name in error["message"], url
        for known in accepted:
            assert known in error["message"], url
    # Nothing was written by the refused requests.
    assert call(app, router, "GET", "/v1/entities?watched=true").json_body()["total"] == 0


def test_an_unknown_body_field_is_refused_and_named():
    app, router = make()
    error = refusal(call(app, router, "PATCH", "/v1/entities/user/alice",
                         {"watched": True, "watch": True}))
    assert error["field"] == "watch" and error["accepted"] == ["tags", "watched"]
    assert "watch is not a field of this request; it accepts: tags, watched." == error["message"]
    error = refusal(call(app, router, "POST", "/v1/entities/user/alice/notes",
                         {"text": "x", "author": "someone else"}))
    assert error["field"] == "author" and error["accepted"] == ["text"]
    assert call(app, router, "GET", "/v1/entities/user/alice").json_body()["notes"] == []
    assert call(app, router, "PATCH", "/v1/entities/user/alice", [1]).status == 400
    assert call(app, router, "PATCH", "/v1/entities/user/alice").status == 400


def test_start_and_end_take_the_forms_of_the_query_api():
    app, router = make()
    for start in ("-30d", "-4w", "-1y", "-7300d", "all", "2026-12-01T00:00:00Z",
                  "2026-12-01T05:30:00%2B05:30", "1797000000"):
        response = call(app, router, "GET", "/v1/entities/user/alice?start=" + start)
        assert response.status == 200, start
        assert response.json_body()["events"] == 2, start
    body = call(app, router, "GET", "/v1/entities/user/alice?start=-2w&end=now").json_body()
    assert body["window"] == {"start": "2026-12-07T12:00:00Z", "end": "2026-12-21T12:00:00Z"}
    body = call(app, router, "GET", "/v1/entities/user/alice?start=-1y").json_body()
    assert body["window"] == {"start": "2025-12-21T12:00:00Z", "end": "2026-12-21T12:00:01Z"}
    body = call(app, router, "GET", "/v1/entities/user/alice?start=all").json_body()
    assert body["window"]["start"] == "1970-01-01T00:00:00Z"
    for url in ("/v1/entities/user/alice?start=yesterday",
                "/v1/entities/user/alice/timeline?start=-3fortnights",
                "/v1/entities?q=alice&start=soon"):
        error = refusal(call(app, router, "GET", url))
        assert error["field"] == "start" and "-2w" in error["message"], url
    error = refusal(call(app, router, "GET", "/v1/entities/user/alice?end=all"))
    assert error["field"] == "end"
    error = refusal(call(app, router, "GET",
                         "/v1/entities/user/alice?start=2026-12-21T00:00:00Z"
                         "&end=2026-12-20T00:00:00Z"))
    assert error["field"] == "start"


def test_an_entity_last_seen_long_ago_says_so_through_the_route():
    app, router = make()
    app.engine.add("main", [{"_time": "2012-03-17T21:15:42.000Z", "_type": "zeek:conn",
                             "_id": "old", "ecs": {"source": {"ip": "192.168.203.63"}}}])
    body = call(app, router, "GET", "/v1/entities/ip/192.168.203.63").json_body()
    assert body["events"] == 0 and body["last_seen_before_window"] == "2012-03-17T21:15:42Z"
    assert body["earlier_window"] == {"start": "2012-02-16T21:15:43Z",
                                      "end": "2012-03-17T21:15:43Z"}
    there = call(app, router, "GET", "/v1/entities/ip/192.168.203.63?start=%s&end=%s" % (
        body["earlier_window"]["start"], body["earlier_window"]["end"])).json_body()
    assert there["events"] == 1 and there["first_seen_at"] == "2012-03-17T21:15:42Z"
    wide = call(app, router, "GET", "/v1/entities/ip/192.168.203.63?start=-7300d").json_body()
    assert wide["events"] == 1 and wide["partial"] is False
