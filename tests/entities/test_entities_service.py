"""Entity search, page, timeline, notes, enrichment and kind detection."""

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.auth import Principal
from trailgrep.entities import (EntityService, alert_entities, enrich, entities_of_event,
                             ip_scope, lookups_view, resolve, resolve_window)
from trailgrep.entities import service as entity_service
from trailgrep.entities.fields import FIELD_MAP, KINDS
from trailgrep.queryapi.errors import QueryApiError
from trailgrep.store.errors import NotFoundError, ValidationError

NOW = 1797854400.0   # 2026-12-21T12:00:00Z


def event(time, kind="aws:cloudtrail", **ecs):
    return {"_time": time, "_type": kind, "_id": "e-" + time[5:23] + kind[:2], "ecs": ecs}


def make_app():
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", [
        event("2026-12-18T09:00:00.000Z", user={"name": "alice", "email": "alice@example.com"},
              source={"ip": "198.51.100.7"}, event={"action": "ConsoleLogin", "outcome": "success"}),
        event("2026-12-20T10:00:01.000Z", user={"name": "alice"}, source={"ip": "198.51.100.7"},
              event={"action": "CreateAccessKey", "outcome": "success"},
              resource={"name": "AKIAIOSFODNN7EXAMPLE", "type": "AccessKey"}),
        event("2026-12-20T10:00:02.000Z", user={"name": "alice"}, source={"ip": "203.0.113.9"},
              event={"action": "GetObject", "outcome": "failure"}),
        event("2026-12-20T11:00:00.000Z", "okta:system", user={"name": "alice"},
              source={"ip": "198.51.100.7"},
              event={"action": "user.session.start", "outcome": "success"},
              resource={"name": "laptop-17", "type": "device"}),
        event("2026-12-20T12:00:00.000Z", "okta:system", user={"name": "bob", "target": {"name": "alice"}},
              source={"ip": "198.51.100.8"}, event={"action": "user.account.update_password"}),
        event("2026-12-20T13:00:00.000Z", "zeek:dns", source={"ip": "198.51.100.7"},
              dns={"question": {"name": "evil.example.com"}}),
    ])
    app.services["entities"] = entity_service.create(app)
    return app


def run_for(app):
    return lambda text, start, end, limit, max_scan=None: app.query(
        Principal.system(), text, start=start, end=end, limit=limit, max_scan=max_scan)


def test_service_module_follows_the_contract():
    app = make_app()
    assert entity_service.NAME == "entities"
    assert isinstance(app.services["entities"], EntityService)


def test_summary_has_first_last_sources_activity_and_related():
    app = make_app()
    page = app.services["entities"].summary(run_for(app), "user", "alice")
    assert page["events"] == 5 and page["events_7d"] == 5
    assert page["first_seen_at"] == "2026-12-18T09:00:00Z"
    assert page["last_seen_at"] == "2026-12-20T12:00:00Z"
    assert page["first_seen_precision"] == "exact" and page["last_seen_precision"] == "exact"
    assert page["sources"] == [
        {"type": "aws:cloudtrail", "events": 3, "first_seen_at": "2026-12-18T09:00:00Z",
         "first_seen_precision": "exact", "last_seen_at": "2026-12-20T10:00:02Z",
         "last_seen_precision": "exact"},
        {"type": "okta:system", "events": 2, "first_seen_at": "2026-12-20T11:00:00Z",
         "first_seen_precision": "exact", "last_seen_at": "2026-12-20T12:00:00Z",
         "last_seen_precision": "exact"}]
    assert page["activity_span_seconds"] == 86400
    assert [point["t"] for point in page["activity"]][0] == "2026-11-21T00:00:00Z"
    assert len(page["activity"]) == 31
    assert page["activity"][-4:] == [
        {"t": "2026-12-18T00:00:00Z", "events": 1, "sources": {"aws:cloudtrail": 1}},
        {"t": "2026-12-19T00:00:00Z", "events": 0, "sources": {}},
        {"t": "2026-12-20T00:00:00Z", "events": 4,
         "sources": {"aws:cloudtrail": 2, "okta:system": 2}},
        {"t": "2026-12-21T00:00:00Z", "events": 0, "sources": {}}]
    assert sum(point["events"] for point in page["activity"]) == 5
    assert [(item["kind"], item["value"], item["events"]) for item in page["related"]] == [
        ("user", "alice@example.com", 1), ("user", "bob", 1),
        ("ip", "198.51.100.7", 3), ("ip", "198.51.100.8", 1), ("ip", "203.0.113.9", 1),
        ("host", "laptop-17", 1), ("access_key", "AKIAIOSFODNN7EXAMPLE", 1)]
    address = [item for item in page["related"] if item["value"] == "198.51.100.7"][0]
    assert address["last_seen_at"] == "2026-12-20T11:00:00Z"
    assert address["roles"] == ["source"]
    assert page["notes"] == [] and page["tags"] == [] and page["watched"] is False
    assert page["hidden"] == [] and page["partial"] is False and page["partial_notes"] == {}
    assert page["related_sample"] == {"events": 5, "matched": 5, "partial": False, "note": None}
    assert page["window"] == {"start": "2026-11-21T12:00:01Z", "end": "2026-12-21T12:00:01Z"}


def test_summary_runs_a_fixed_number_of_queries():
    app = make_app()
    texts = []

    def run(text, start, end, limit, max_scan=None):
        texts.append(text)
        return app.query(Principal.system(), text, start=start, end=end, limit=limit,
                         max_scan=max_scan)

    app.services["entities"].summary(run, "ip", "198.51.100.7")
    assert len(texts) == 5
    assert [text.split(" | ")[1] if " | " in text else "" for text in texts] == [
        "stats count() as events, min(_time) as first_seen, max(_time) as last_seen by _type",
        "timechart span=1d count() as events by _type", "stats count() as events", "",
        "stats count() as events, min(_time) as first_seen, max(_time) as last_seen"]
    app.services["entities"].summary(run, "hash", "0" * 64, start="-6h")
    assert len(texts) == 10
    # A window that starts at the beginning of time has nothing before it to look at.
    app.services["entities"].summary(run, "ip", "198.51.100.7", start="all")
    assert len(texts) == 14
    texts[:] = []
    app.services["entities"].timeline(run, "ip", "198.51.100.7")
    assert len(texts) == 1
    texts[:] = []
    # the list: one aggregation per field of every kind, and nothing else
    found = app.services["entities"].search(run, q="198.51")
    fields = [ref for kind in KINDS for ref in FIELD_MAP[kind]]
    assert len(texts) == len(fields) == 22 and found["queries"]["run"] == 22
    assert all(" | stats count() as events, min(_time) as first_seen, max(_time) as "
               "last_seen by " in text for text in texts)
    assert sorted(text.rsplit(" by ", 1)[1] for text in texts) == sorted(
        "%s, _type" % ref.field for ref in fields)


def test_summary_of_an_unseen_entity_is_empty_not_an_error():
    app = make_app()
    page = app.services["entities"].summary(run_for(app), "hash", "0" * 64)
    assert page["events"] == 0 and page["first_seen_at"] is None and page["sources"] == []
    assert page["events_7d"] == 0 and page["alerts_7d"] == 0 and page["related"] == []
    assert len(page["activity"]) == 31
    assert all(point["events"] == 0 and point["sources"] == {} for point in page["activity"])
    assert page["alerts"] == [] and page["cases"] == []


def test_activity_is_per_hour_for_a_short_window_and_bounded_for_a_long_one():
    app = make_app()
    service = app.services["entities"]
    page = service.summary(run_for(app), "user", "alice", start="2026-12-20T09:30:00Z",
                           end="2026-12-20T13:00:00Z")
    assert page["activity_span_seconds"] == 3600
    assert [(point["t"], point["events"]) for point in page["activity"]] == [
        ("2026-12-20T09:00:00Z", 0), ("2026-12-20T10:00:00Z", 2),
        ("2026-12-20T11:00:00Z", 1), ("2026-12-20T12:00:00Z", 1)]
    page = service.summary(run_for(app), "user", "alice", start="2020-01-01T00:00:00Z")
    assert [point["t"] for point in page["activity"]] == [
        "2026-12-18T00:00:00Z", "2026-12-19T00:00:00Z", "2026-12-20T00:00:00Z"]
    assert service.summary(run_for(app), "hash", "0" * 64,
                           start="2020-01-01T00:00:00Z")["activity"] == []


def test_summary_window_limits_what_is_counted():
    app = make_app()
    page = app.services["entities"].summary(run_for(app), "user", "alice",
                                            start="2026-12-20T00:00:00Z")
    assert page["events"] == 4
    with pytest.raises(QueryApiError) as refused:
        app.services["entities"].summary(run_for(app), "user", "alice", start="yesterday")
    assert refused.value.status == 400 and refused.value.code == "invalid_request"
    assert refused.value.details == {"field": "start"}
    with pytest.raises(QueryApiError):
        app.services["entities"].summary(run_for(app), "user", "alice",
                                         start="2026-12-21T00:00:00Z", end="2026-12-20T00:00:00Z")


def test_summary_hides_what_the_caller_may_not_read():
    app = make_app()
    page = app.services["entities"].summary(run_for(app), "user", "alice", with_cases=False,
                                            with_alerts=False)
    assert page["alerts"] is None and page["cases"] is None and page["notes"] is None
    assert page["alerts_7d"] is None and page["hidden"] == ["alerts", "cases", "notes"]


def test_related_alerts_and_cases():
    app = make_app()
    hit = app.store.create("alerts", {"rule_id": "r1", "title": "Key made", "severity": "high",
                                      "group": {"ecs.user.name": "alice"}})
    app.store.create("alerts", {"rule_id": "r1", "title": "Other", "group": {"ecs.user.name": "bob"}})
    sample = app.store.create("alerts", {"rule_id": "r2", "title": "By sample", "samples": [
        {"_time": "2026-12-20T10:00:00.000Z", "ecs": {"user": {"email": "alice"}}}]})
    linked = app.store.create("cases", {"title": "Linked", "alerts": [hit.id]})
    pinned = app.store.create("cases", {"title": "Pinned", "pins": [
        {"kind": "event", "event": {"ecs": {"user": {"name": "alice"}}}}]})
    app.store.create("cases", {"title": "Unrelated"})
    page = app.services["entities"].summary(run_for(app), "user", "alice")
    assert {item["id"] for item in page["alerts"]} == {hit.id, sample.id}
    assert page["alerts"][0]["title"] in ("Key made", "By sample")
    assert page["alerts_7d"] == 2
    assert set(page["alerts"][0]) == {"id", "title", "severity", "status", "rule_id", "time",
                                      "created_at", "case_id"}
    assert all(set(item) == {"id", "title", "status", "severity", "reason"}
               for item in page["cases"])
    assert {item["id"]: item["reason"] for item in page["cases"]} == {
        linked.id: "1 linked alert about it", pinned.id: "a pinned event mentions it"}


def test_timeline_is_newest_first_one_line_per_event():
    app = make_app()
    page = app.services["entities"].timeline(run_for(app), "ip", "198.51.100.7")
    assert [item["time"] for item in page["items"]] == [
        "2026-12-20T13:00:00Z", "2026-12-20T11:00:00Z", "2026-12-20T10:00:01Z",
        "2026-12-18T09:00:00Z"]
    assert page["next"] is None and page["partial"] is False and page["note"] is None
    first = page["items"][0]
    assert page["total"] == 4
    assert first["source_type"] == "zeek:dns" and first["action"] is None
    assert first["role"] == "source" and first["summary"] == "zeek:dns event"
    assert first["entities"] == [{"kind": "domain", "value": "evil.example.com", "role": "queried"}]
    assert first["line"] == "2026-12-20T13:00:00Z zeek:dns domain=evil.example.com"
    assert first["event_id"] == "e-12-20T13:00:00.000ze" and first["index"] == "main"
    second = page["items"][1]
    assert second["summary"] == "user.session.start by alice"
    assert second["line"] == ("2026-12-20T11:00:00Z okta:system user.session.start success "
                              "user=alice host=laptop-17")
    assert all({"kind": "ip", "value": "198.51.100.7"} != {k: e[k] for k in ("kind", "value")}
               for item in page["items"] for e in item["entities"])


def test_timeline_pages_without_gaps_or_repeats_even_on_equal_times():
    app = FakeApp(now=lambda: NOW)
    events = []
    for number in range(7):
        events.append({"_time": "2026-12-20T10:00:00.000Z", "_type": "t", "_id": "same%d" % number,
                       "ecs": {"user": {"name": "alice"}}})
    for number in range(4):
        events.append({"_time": "2026-12-20T09:00:0%d.000Z" % number, "_type": "t",
                       "_id": "old%d" % number, "ecs": {"user": {"name": "alice"}}})
    app.engine.add("main", events)
    service = entity_service.create(app)
    seen = []
    cursor = None
    pages = 0
    while True:
        page = service.timeline(run_for(app), "user", "alice", limit=3, cursor=cursor)
        seen.extend(item["event_id"] for item in page["items"])
        assert page["total"] == 11
        pages += 1
        cursor = page["next"]
        if cursor is None:
            break
        assert pages < 10
    assert len(seen) == 11 and len(set(seen)) == 11
    assert pages == 4
    assert seen[:7] == sorted(seen[:7], reverse=True) or set(seen[:7]) == {"same%d" % n for n in range(7)}
    assert seen[7:] == ["old3", "old2", "old1", "old0"]
    with pytest.raises(ValidationError):
        service.timeline(run_for(app), "user", "alice", cursor="not-a-cursor")


def test_search_finds_values_by_token_prefix_and_ranks_them():
    app = make_app()
    service = app.services["entities"]
    found = service.search(run_for(app), q="198.51.100")
    assert [(item["kind"], item["value"], item["events"]) for item in found["items"]] == [
        ("ip", "198.51.100.7", 4), ("ip", "198.51.100.8", 1)]
    assert found["items"][0]["sources"] == ["aws:cloudtrail", "okta:system", "zeek:dns"]
    assert found["items"][0]["last_seen_at"] == "2026-12-20T13:00:00Z"
    assert found["items"][0]["first_seen_at"] == "2026-12-18T09:00:00Z"
    assert found["partial"] is False and found["notes"] == []
    assert found["total"] == 2 and found["items"][0]["events_7d"] == 4
    assert service.search(run_for(app), q="198.51.100", limit=1)["total"] == 2
    wide = service.search(run_for(app), q="198.51.100", start="2026-12-01T00:00:00Z")
    assert [(item["events"], item["events_7d"]) for item in wide["items"]] == [(4, 4), (1, 1)]
    found = service.search(run_for(app), kind="user", q="ali")
    assert [item["value"] for item in found["items"]] == ["alice", "alice@example.com"]
    found = service.search(run_for(app), kind="domain", q="")
    assert [item["value"] for item in found["items"]] == ["evil.example.com"]
    assert service.search(run_for(app), q='"|)(')["items"] == []
    with pytest.raises(ValidationError):
        service.search(run_for(app), kind="planet", q="x")


def test_search_includes_stored_entities_and_marks_watched():
    app = make_app()
    service = app.services["entities"]
    service.update("user", "mallory", {"watched": True, "tags": ["vip"]})
    service.add_note("user", "alice", "Reported phishing", author="ana")
    found = service.search(run_for(app), kind="user", q="")
    by_value = {item["value"]: item for item in found["items"]}
    assert by_value["mallory"]["watched"] is True and by_value["mallory"]["events"] == 0
    assert by_value["mallory"]["tags"] == ["vip"]
    assert by_value["alice"]["notes"] == 1 and by_value["alice"]["events"] == 5
    assert "mallory" not in {item["value"] for item in
                             service.search(run_for(app), kind="user", q="", with_stored=False)["items"]}
    assert [item["value"] for item in service.watchlist()] == ["mallory"]
    # The watchlist reads no event: it does not know how many there are, and says so.
    # It gave 0, and the list showed "0 events" for an entity that has a hundred.
    assert [(item["events"], item["events_7d"]) for item in service.watchlist()] == [(None, None)]


def test_search_counts_the_alerts_of_the_week_per_entity():
    app = make_app()
    service = app.services["entities"]
    app.store.create("alerts", {"rule_id": "r1", "title": "One",
                                "group": {"ecs.user.name": "alice", "ecs.source.ip": "198.51.100.7"}})
    app.store.create("alerts", {"rule_id": "r1", "title": "Two", "group": {"user.name": "alice"}})
    app.store.create("alerts", {"rule_id": "r2", "title": "Upper case address", "entities": [
        {"kind": "domain", "value": "EVIL.example.com"}]})
    found = service.search(run_for(app), q="")
    counts = {(item["kind"], item["value"]): item["alerts_7d"] for item in found["items"]}
    assert counts[("user", "alice")] == 2 and counts[("ip", "198.51.100.7")] == 1
    assert counts[("domain", "evil.example.com")] == 1 and counts[("user", "bob")] == 0
    hidden = service.search(run_for(app), q="", with_alerts=False)
    assert all(item["alerts_7d"] is None for item in hidden["items"])
    page = service.summary(run_for(app), "domain", "evil.example.com")
    assert page["alerts_7d"] == 1 and [item["title"] for item in page["alerts"]] == [
        "Upper case address"]


def test_notes_tags_and_watch_flag_are_stored_per_entity():
    app = make_app()
    service = app.services["entities"]
    note = service.add_note("ip", "198.51.100.7", "Seen in **two** cases", author="ana")
    assert note["id"].startswith("note_") and note["author"] == "ana"
    assert note["created_at"].startswith("2026-12-21T12:00:00")
    service.update("ip", "198.51.100.7", {"tags": ["tor", "blocked"], "watched": True})
    page = service.summary(run_for(app), "ip", "198.51.100.7")
    assert page["notes"] == [{"id": note["id"], "at": note["created_at"], "author": "ana",
                              "text": "Seen in **two** cases"}]
    assert page["tags"] == ["tor", "blocked"] and page["watched"] is True
    assert app.store.get("entities", "ip:198.51.100.7").body["kind"] == "ip"
    service.delete_note("ip", "198.51.100.7", note["id"])
    assert service.summary(run_for(app), "ip", "198.51.100.7")["notes"] == []
    with pytest.raises(NotFoundError):
        service.delete_note("ip", "198.51.100.7", note["id"])
    with pytest.raises(NotFoundError):
        service.delete_note("ip", "203.0.113.200", "note_x")
    for bad in ({"tags": "x"}, {"tags": ["a", "a"]}, {"watched": "yes"}, {"owner": "me"}, []):
        with pytest.raises(ValidationError):
            service.update("ip", "198.51.100.7", bad)
    for bad in ("", "   ", None, "x" * 20001):
        with pytest.raises(ValidationError):
            service.add_note("ip", "198.51.100.7", bad)


def test_entities_of_event_reads_the_table_and_its_conditions():
    found = entities_of_event({"ecs": {
        "user": {"name": "alice", "id": "alice", "target": {"name": "bob"}},
        "source": {"ip": "198.51.100.7"}, "destination": {"ip": ["203.0.113.1", "203.0.113.2"]},
        "resource": {"name": "web-1", "type": "host"}, "url": {"domain": "example.com"},
        "file": {"hash": {"sha256": "ab" * 32}}}})
    assert [(e.kind, e.value, e.role) for e in found] == [
        ("user", "alice", "actor"), ("user", "bob", "target"), ("ip", "198.51.100.7", "source"),
        ("ip", "203.0.113.1", "destination"), ("ip", "203.0.113.2", "destination"),
        ("host", "web-1", "resource"), ("domain", "example.com", "requested"),
        ("hash", "ab" * 32, "file")]
    # A resource that is not a host, an access key or a domain is a `resource`; one
    # that is listed under its own kind is not listed twice.
    bucket = entities_of_event({"ecs": {"resource": {"name": "logs", "type": "bucket"}}})
    assert [(e.kind, e.value, e.role) for e in bucket] == [("resource", "logs", "resource")]
    untyped = entities_of_event({"ecs": {"resource": {"name": "logs"}}})
    assert [(e.kind, e.value) for e in untyped] == [("resource", "logs")]
    assert "resource" not in [e.kind for e in found]
    assert entities_of_event({"ecs": {"resource": {"name": "AKIAIOSFODNN7EXAMPLE",
                                                   "type": "AccessKey"}}})[0].kind == "access_key"
    assert entities_of_event({"user": "alice"}) == [] and entities_of_event(None) == []


def test_alert_entities_reads_group_samples_and_lists():
    found = alert_entities({
        "group": {"ecs.source.ip": "198.51.100.7", "userIdentity.arn":
                  "arn:aws:iam::111122223333:user/alice", "eventName": "CreateAccessKey",
                  "user.name": "bob"},
        "samples": [{"ecs": {"url": {"domain": "example.com"}}}],
        "entities": [{"kind": "hash", "value": "ab" * 16}, {"kind": "nope", "value": "x"}]})
    assert found == {("ip", "198.51.100.7"), ("user", "arn:aws:iam::111122223333:user/alice"),
                     ("user", "bob"), ("domain", "example.com"), ("hash", "ab" * 16)}
    assert alert_entities(None) == set() and alert_entities({"group": "x"}) == set()


def test_resolve_detects_the_kind_of_a_pasted_value():
    def best(text):
        found = resolve(text)
        return (found[0].kind, found[0].value) if found else None

    assert best("198.51.100.7") == ("ip", "198.51.100.7")
    assert best(" 198.51.100.7:443, ") == ("ip", "198.51.100.7")
    assert best("2001:DB8::1") == ("ip", "2001:db8::1")
    assert best("198[.]51[.]100[.]7") == ("ip", "198.51.100.7")
    assert best("AKIAIOSFODNN7EXAMPLE") == ("access_key", "AKIAIOSFODNN7EXAMPLE")
    assert best("9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08") == (
        "hash", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
    assert best("0cc175b9c0f1b6a831c399e269772661")[0] == "hash"
    assert best("alice@example.com") == ("user", "alice@example.com")
    assert best("arn:aws:iam::111122223333:user/alice")[0] == "user"
    assert best("CORP\\alice") == ("user", "CORP\\alice")
    assert best("Evil.Example.com.") == ("domain", "evil.example.com")
    assert best("hxxps://evil[.]example[.]com/path?q=1") == ("domain", "evil.example.com")
    assert best("https://198.51.100.7:8443/x") == ("ip", "198.51.100.7")
    assert best("web-01") == ("host", "web-01")
    assert best("alice") == ("user", "alice")
    assert best('"alice"') == ("user", "alice")
    assert [c.kind for c in resolve("web.example.com")] == ["domain", "host"]
    assert [c.kind for c in resolve("alice")] == ["user", "host"]
    assert resolve("") == [] and resolve(None) == [] and resolve("x" * 5000) == []


def test_ip_scope_separates_private_public_and_documentation():
    assert ip_scope("10.1.2.3")["scope"] == "private" and ip_scope("10.1.2.3")["public"] is False
    assert ip_scope("192.168.0.1")["scope"] == "private"
    assert ip_scope("fd00::1")["scope"] == "private"
    assert ip_scope("127.0.0.1")["scope"] == "loopback"
    assert ip_scope("169.254.1.1")["scope"] == "link_local"
    assert ip_scope("100.64.0.1")["scope"] == "carrier_nat"
    assert ip_scope("198.51.100.7")["scope"] == "documentation"
    assert ip_scope("8.8.8.8") == {"version": 4, "scope": "public", "public": True,
                                   "summary": "a public address"}
    assert ip_scope("2606:4700::1111")["public"] is True
    assert ip_scope("::ffff:10.0.0.1")["scope"] == "private"
    assert ip_scope("not an ip") is None


def test_enrichment_uses_lookup_tables_when_they_exist():
    bare = enrich("ip", "198.51.100.7", None)
    assert bare["ip"]["scope"] == "documentation" and bare["geo"] is None
    assert bare["threat_intel"] == [] and "not available" in bare["notes"][0]

    class Table(object):
        def __init__(self, rows):
            self._rows = rows

        def rows(self):
            return iter(self._rows)

    lookups = {
        "geoip_city": [{"network": "198.51.100.0/24", "country_code": "nl", "city": "Example"}],
        "tor_exits": Table([{"indicator": "198.51.100.7", "type": "ipv4", "source": "tor"}]),
        "bad_networks": [{"indicator": "198.51.0.0/16", "type": "cidr", "source": "feed"}],
        "employees": [{"email": "alice@example.com", "team": "it"}],
        "broken": 7,
    }
    found = enrich("ip", "198.51.100.7", lookups)
    assert found["geo"]["country_iso_code"] == "NL" and found["geo"]["table"] == "geoip_city"
    assert [(hit["table"], hit["source"]) for hit in found["threat_intel"]] == [
        ("bad_networks", "feed"), ("tor_exits", "tor")]
    assert "employees" not in found["tables_checked"]
    assert enrich("domain", "EVIL.example.com", {"feed": [{"indicator": "evil.example.com"}]}
                  )["threat_intel"][0]["indicator"] == "evil.example.com"
    assert enrich("user", "alice", lookups)["threat_intel"] == []

    class Exploding(dict):
        def keys(self):
            raise RuntimeError("down")

    assert enrich("ip", "198.51.100.7", Exploding())["threat_intel"] == []


def test_lookups_view_is_the_short_form_of_what_enrichment_found():
    assert lookups_view(enrich("ip", "198.51.100.7", None)) == {"geoip": None, "intel": []}

    class Table(object):
        """A table as the lookups service hands it out: columns, info and lookup()."""
        columns = ["indicator", "type", "source", "first_seen", "last_seen", "confidence"]
        info = {"format": "csv"}

        def lookup(self, key):
            if key == "198.51.100.7":
                return {"indicator": "198.51.100.0/24", "type": "cidr", "source": "feed",
                        "first_seen": "2026-12-01T00:00:00Z", "last_seen": "2026-12-20T00:00:00Z",
                        "confidence": "80"}
            return None

    class City(object):
        columns = []
        info = {"format": "mmdb"}

        def lookup(self, key):
            return {"country": {"iso_code": "NL", "names": {"en": "Netherlands"}},
                    "city": {"names": {"en": "Example"}}, "autonomous_system_number": 64500,
                    "autonomous_system_organization": "Example Hosting"}

    view = lookups_view(enrich("ip", "198.51.100.7", {"bad_networks": Table(), "city": City()}))
    assert view["geoip"] == {"country_iso_code": "NL", "country_name": "Netherlands",
                             "city": "Example", "asn": 64500, "as_org": "Example Hosting",
                             "table": "city"}
    assert view["intel"] == [{
        "feed": "bad_networks", "match": "198.51.100.0/24",
        "first_listed_at": "2026-12-01T00:00:00Z", "last_seen_at": "2026-12-20T00:00:00Z",
        "confidence": "80", "source": "feed", "type": "cidr"}]
    assert lookups_view(enrich("ip", "203.0.113.1", {"bad_networks": Table()})) == {
        "geoip": None, "intel": []}


def test_summary_includes_enrichment_from_the_lookups_service():
    app = make_app()
    app.services["lookups"] = {"feodo": [{"indicator": "198.51.100.7", "source": "feodo"}]}
    page = app.services["entities"].summary(run_for(app), "ip", "198.51.100.7")
    assert page["enrichment"]["ip"]["public"] is False
    assert page["enrichment"]["threat_intel"][0]["table"] == "feodo"
    assert [(hit["feed"], hit["match"], hit["source"]) for hit in page["lookups"]["intel"]] == [
        ("feodo", "198.51.100.7", "feodo")]
    assert page["lookups"]["geoip"] is None


def test_resolve_window_defaults_and_forms():
    assert resolve_window(None, None, 1000.0, 100) == (901, 1001)
    assert resolve_window("-1h", "now", NOW) == (int(NOW) - 3600, int(NOW))
    assert resolve_window("2026-12-20T00:00:00Z", "2026-12-21T00:00:00Z", NOW) == (
        1797724800, 1797811200)
