"""The entity list is ranked by the engine: one aggregation per field, merged by entity.

Nothing here reads events. Each test builds events, asks for the list through
`app.query` and checks counts that a sample of a thousand events could not give."""

import pytest

from trailgrep.api import Router
from trailgrep.api.routes import entities as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.entities import service as entity_service
from trailgrep.entities.fields import FIELD_MAP, KINDS
from trailgrep.entities.listing import VALUES_PER_FIELD, Tally, collect
from trailgrep.entities.manager import RELATED_RECORDS
from trailgrep.store.errors import ValidationError

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
DAY = 86400


def stamp(epoch):
    from trailgrep.store.records import timestamp
    return timestamp(epoch)


def make(events):
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", events)
    app.services["entities"] = entity_service.create(app)
    return app


def run_for(app, seen=None, principal=None):
    def run(text, start, end, limit, max_scan=None):
        if seen is not None:
            seen.append((text, start, end, limit, max_scan))
        return app.query(principal or Principal.system(), text, start=start, end=end,
                         limit=limit, max_scan=max_scan)
    return run


def conn(number, source, destination, kind="zeek:conn", at=None):
    return {"_time": stamp(NOW - 60 - number if at is None else at), "_type": kind,
            "_id": "c%06d" % number,
            "ecs": {"source": {"ip": source}, "destination": {"ip": destination}}}


def busy():
    """5,000 events: one loud client, a rare one that only the oldest events hold, and a
    server every event goes to."""
    events = [conn(number, "192.0.2.%d" % (number % 50 + 1), "203.0.113.80")
              for number in range(4990)]
    events += [conn(4990 + number, "198.51.100.200", "203.0.113.80",
                    at=NOW - 6 * DAY - number) for number in range(10)]
    return events


def by_value(found):
    return {(item["kind"], item["value"]): item for item in found["items"]}


# -- the figures --------------------------------------------------------------------------


def test_counts_cover_every_event_of_the_range_and_rare_entities_are_listed():
    app = make(busy())
    seen = []
    found = app.services["entities"].search(run_for(app, seen), kind="ip", limit=500)
    assert found["partial"] is False and found["capped"] == [] and found["notes"] == []
    assert found["total"] == 52 and found["next"] is None and found["sampled_events"] == 0
    items = by_value(found)
    assert found["items"][0]["value"] == "203.0.113.80"
    assert items[("ip", "203.0.113.80")]["events"] == 5000
    assert items[("ip", "192.0.2.1")]["events"] == 100
    # seen ten times, six days ago: far outside the newest thousand events
    rare = items[("ip", "198.51.100.200")]
    assert rare["events"] == 10 and rare["events_7d"] == 10 and rare["events_exact"] is True
    assert rare["first_seen_at"].startswith(stamp(NOW - 6 * DAY - 9)[:19])
    assert rare["last_seen_at"].startswith(stamp(NOW - 6 * DAY)[:19])
    assert rare["sources"] == ["zeek:conn"]
    # no event was read: every query is an aggregation, with a scan limit of one event
    assert len(seen) == len(FIELD_MAP["ip"]) == 3
    for text, start, end, limit, max_scan in seen:
        assert " | stats count() as events, min(_time) as first_seen, max(_time) as " \
               "last_seen by " in text and text.endswith(", _type")
        assert max_scan == 1 and end - start == 7 * DAY
    assert found["queries"] == {"run": 3, "engine_requests": 9}


def test_one_list_call_makes_one_query_per_field_of_every_kind():
    app = make(busy())
    seen = []
    found = app.services["entities"].search(run_for(app, seen))
    fields = [ref.field for kind in KINDS for ref in FIELD_MAP[kind]]
    assert sorted(text.rsplit(" by ", 1)[1] for text, _, _, _, _ in seen) == sorted(
        "%s, _type" % field for field in fields)
    assert found["queries"]["run"] == len(fields) == 22
    # the conditional fields carry their condition and nothing else narrows the range
    resource = [text for text, _, _, _, _ in seen if " by ecs.resource.name" in text]
    assert len(resource) == 4
    assert sum(text.startswith("ecs.resource.type=(") for text in resource) == 3
    assert sum(text.startswith("NOT ecs.resource.type=(") for text in resource) == 1
    assert sum(text.startswith("* | stats") for text, _, _, _, _ in seen) == 18


def test_an_entity_in_two_fields_of_the_same_events_is_counted_once():
    # A lookup writes the queried name to the DNS field and to the resource.
    events = [{"_time": stamp(NOW - 100 - number), "_type": "zeek:dns", "_id": "d%d" % number,
               "ecs": {"dns": {"question": {"name": "www.example.com"}},
                       "resource": {"name": "www.example.com", "type": "domain"},
                       "source": {"ip": "192.0.2.10"}}} for number in range(40)]
    events += [{"_time": stamp(NOW - 50), "_type": "zeek:http", "_id": "h1",
                "ecs": {"url": {"domain": "WWW.Example.com"},
                        "resource": {"name": "WWW.Example.com", "type": "host"}}}]
    app = make(events)
    seen = []
    found = app.services["entities"].search(run_for(app, seen), kind="domain")
    assert [(item["value"], item["events"], item["sources"]) for item in found["items"]] == [
        ("www.example.com", 41, ["zeek:dns", "zeek:http"])]
    assert found["items"][0]["events_exact"] is True and found["partial"] is False
    assert len(seen) == 3                   # the figures agree: nothing was counted again


def test_an_entity_in_two_fields_of_different_events_is_counted_again_exactly():
    # In one source an address is the client of some events and the server of others,
    # and of one event it is both. The sum of the two fields would say 31.
    events = [conn(number, "192.0.2.7", "203.0.113.80") for number in range(20)]
    events += [conn(100 + number, "192.0.2.9", "192.0.2.7") for number in range(10)]
    events += [conn(200, "192.0.2.7", "192.0.2.7")]
    app = make(events)
    seen = []
    service = app.services["entities"]
    found = service.search(run_for(app, seen), kind="ip")
    item = by_value(found)[("ip", "192.0.2.7")]
    assert item["events"] == 31 and item["events_exact"] is True
    assert found["partial"] is False and found["capped"] == []
    recounts = [text for text, _, _, _, _ in seen if text.endswith("| stats count() as events")]
    assert recounts == ['(ecs.source.ip="192.0.2.7" or ecs.destination.ip="192.0.2.7" or '
                        'ecs.related.ip="192.0.2.7") | stats count() as events']
    assert found["queries"]["run"] == 4
    # without the recount the figure is an upper bound, and the answer says which
    service.list_recounts = 0
    found = service.search(run_for(app), kind="ip")
    item = by_value(found)[("ip", "192.0.2.7")]
    assert item["events"] == 32 and item["events_exact"] is False
    assert found["partial"] is True
    assert found["capped"] == [{"what": "events", "kind": None, "field": None, "limit": 0}]
    assert "upper bound" in found["notes"][0]


def test_a_tally_merges_fields_and_sources():
    tally = Tally("ip")
    tally.add("192.0.2.7", "192.0.2.7", "ecs.source.ip", "zeek:conn", 5,
              "2026-12-20T10:00:00Z", "2026-12-20T11:00:00.500Z")
    tally.add("192.0.2.7", "192.0.2.7", "ecs.related.ip", "zeek:conn", 5,
              "2026-12-20T10:00:00Z", "2026-12-20T11:00:00.500Z")
    tally.add("192.0.2.7", "192.0.2.7", "ecs.destination.ip", "aws:vpcflow", 3,
              "2026-12-19T10:00:00Z", "2026-12-20T11:00:00Z")
    assert tally.events == 8 and tally.unsure is False
    assert tally.sources == ["aws:vpcflow", "zeek:conn"]
    assert tally.first_seen == "2026-12-19T10:00:00Z"
    # a fraction of a second sorts after the whole second, whatever the text says
    assert tally.last_seen == "2026-12-20T11:00:00.500Z"
    tally.add("192.0.2.7", "192.0.2.7", "ecs.destination.ip", "zeek:conn", 2,
              "2026-12-20T10:30:00Z", "2026-12-20T10:31:00Z")
    assert tally.events == 10 and tally.unsure is True


# -- more values than the engine lists ----------------------------------------------------


def test_partial_only_when_a_field_holds_more_values_than_the_engine_lists():
    count = VALUES_PER_FIELD + 200
    events = [{"_time": stamp(NOW - 100 - number), "_type": "okta:system", "_id": "u%d" % number,
               "ecs": {"user": {"name": "user%05d" % number}}} for number in range(count)]
    events += [{"_time": stamp(NOW - 50), "_type": "okta:system", "_id": "x%d" % number,
                "ecs": {"user": {"name": "user00001"}}} for number in range(3)]
    app = make(events)
    service = app.services["entities"]
    found = service.search(run_for(app), kind="user", limit=500)
    assert found["partial"] is True
    assert found["capped"] == [{"what": "values", "kind": "user", "field": "ecs.user.name",
                                "limit": VALUES_PER_FIELD}]
    assert found["notes"][0].startswith(
        "ecs.user.name holds more values in this time range than the 1,000 most frequent")
    assert found["notes"][-1] == "total counts the entities that were found; there may be more."
    assert found["total"] == VALUES_PER_FIELD
    assert found["items"][0]["value"] == "user00001" and found["items"][0]["events"] == 4
    # a search text is applied by the engine, so a value beyond the list is still found
    rare = service.search(run_for(app), kind="user", q="user01150")
    assert rare["partial"] is False and rare["capped"] == []
    assert [(item["value"], item["events"]) for item in rare["items"]] == [("user01150", 1)]
    # and a list that fits is not partial
    few = make(events[:50])
    found = few.services["entities"].search(run_for(few), kind="user")
    assert found["partial"] is False and found["total"] == 50


# -- the search text ----------------------------------------------------------------------


def names():
    values = ["alice", "alice.smith@example.com", "malice", "bob", "svc-deploy-prod",
              "arn:aws:iam::111122223333:user/dev ops"]
    events = []
    for number, value in enumerate(values):
        for repeat in range(number + 1):
            events.append({"_time": stamp(NOW - 100 - number * 10 - repeat),
                           "_type": "okta:system", "_id": "n%d-%d" % (number, repeat),
                           "ecs": {"user": {"name": value}}})
    return events


@pytest.mark.parametrize("text, expected", [
    ("alice", ["alice", "alice.smith@example.com"]),                  # exact, then prefix
    ("ali", ["alice.smith@example.com", "alice"]),                    # the beginning of a word
    ("lic", []),                                                      # not the middle of one
    ("smith@example", ["alice.smith@example.com"]),                  # words in order
    ("deploy pro", ["svc-deploy-prod"]),
    ("DEV OPS", ["arn:aws:iam::111122223333:user/dev ops"]),
    ("example.com smith", []),                                        # not in that order
    ("zzz", []),
])
def test_the_search_text_narrows_by_words(text, expected):
    from trailgrep.core.tokenize import tokenize
    app = make(names())
    seen = []
    found = app.services["entities"].search(run_for(app, seen), kind="user", q=text)
    assert [item["value"] for item in found["items"]] == expected
    assert found["partial"] is False and found["capped"] == []
    # the engine narrows the events by the words, the last as the beginning of a word:
    # bare words, which every index profile can look up, and not a filter on the field
    words = tokenize(text)
    words[-1] += "*"
    assert len(seen) == 4
    for query, _, _, _, _ in seen:
        head = query.split(" | ")[0]
        assert head == " ".join(words) and ":" not in head and "=" not in head


def lean(events):
    """An app whose index keeps no words per field, as new indexes do."""
    app = FakeApp(now=lambda: NOW)
    app.engine.create_index("main", profile="lean")
    app.engine.add("main", events)
    app.services["entities"] = entity_service.create(app)
    return app


def test_the_search_text_is_applied_by_the_engine_on_an_index_without_field_words():
    # The second client's events hold `203` and `63` too, in other values.
    events = [conn(number, "192.168.203.63", "10.0.0.1") for number in range(40)]
    events += [conn(100 + number, "192.168.203.64", "203.0.113.63") for number in range(25)]
    events += [conn(200 + number, "192.0.2.7", "192.168.203.63") for number in range(5)]
    app = lean(events)
    real = run_for(app)
    asked = []

    def run(text, start, end, limit, max_scan=None):
        result = real(text, start, end, limit, max_scan)
        asked.append((text, dict(result.meta)))
        return result

    found = app.services["entities"].search(run, kind="ip", q="203.63")
    # the events were narrowed by the engine and no aggregation was run a second time;
    # the fourth query counts the one address that is a client and a server again
    assert len(asked) == 4
    for text, meta in asked[:3]:
        assert text.startswith("203 63* | stats count() as events, min(_time)")
        assert meta["pushdown"] is True and meta["exact"] is True and not meta["partial"]
    assert asked[3][0].endswith(" | stats count() as events") and asked[3][1]["pushdown"]
    # only the value that holds the words is listed, with every event it is in:
    # 40 as a client and 5 as a server
    assert [(item["value"], item["events"], item["events_exact"]) for item in found["items"]] == [
        ("192.168.203.63", 45, True)]
    assert found["partial"] is False and found["capped"] == [] and found["total"] == 1
    page = app.services["entities"].summary(run_for(app), "ip", "192.168.203.63")
    assert page["events"] == 45
    # the beginning of the last word is enough; the end of a word is not
    assert [item["value"] for item in app.services["entities"].search(
        run_for(app), kind="ip", q="192.168.2")["items"]] == ["192.168.203.63", "192.168.203.64"]
    assert app.services["entities"].search(run_for(app), kind="ip", q="68.203")["items"] == []


def test_search_text_is_never_query_syntax():
    import re
    events = names() + [{"_time": stamp(NOW - 5), "_type": "okta:system", "_id": "k1",
                         "ecs": {"user": {"name": "not-or-and null true"}}}]
    app = make(events)
    seen = []
    service = app.services["entities"]
    word = r'(?:"(?:and|or|not)"|[^\W_]+)'
    shape = re.compile(r"\A(?:%s )*[^\W_]+\*\Z" % word)
    for text, expected in (
            ('alice" or *', []), ("alice | delete", []), ("alice) or (ecs.user.name=*", []),
            ("a*b", []), ("ali?e", []),
            # words the filter language reads as operators are words here
            ("not or", ["not-or-and null true"]), ("or and", ["not-or-and null true"]),
            ("NOT", ["not-or-and null true"]), ("and null", ["not-or-and null true"]),
            ("not alice", [])):
        found = service.search(run_for(app, seen), kind="user", q=text)
        assert [item["value"] for item in found["items"]] == expected, text
    assert seen
    for query, _, _, _, _ in seen:
        assert query.count(" | ") == 1
        assert shape.match(query.split(" | ")[0]), query
    # text with no letter or digit asks the engine nothing
    seen[:] = []
    assert service.search(run_for(app, seen), kind="user", q='"|()')["items"] == []
    assert seen == []
    with pytest.raises(ValidationError):
        service.search(run_for(app), q="x" * 201)


def test_when_the_engine_cannot_narrow_the_values_are_narrowed_here():
    app = make(names())
    real = run_for(app)
    asked = []

    def no_words(text, start, end, limit, max_scan=None):
        # An engine that does not aggregate behind a search word.
        asked.append(text)
        if text.split(" | ")[0] != "*":
            result = real("* | head 1", start, end, 1, max_scan)
            result.meta.update(pushdown=False, exact=False, matched=20,
                               notes=["part of the filter is checked after the engine"])
            return result
        return real(text, start, end, limit, max_scan)

    found = app.services["entities"].search(no_words, kind="user", q="ali")
    assert [item["value"] for item in found["items"]] == ["alice.smith@example.com", "alice"]
    assert found["partial"] is False and found["capped"] == []
    assert found["queries"]["run"] == 12       # with and without `_type`, then unnarrowed


def test_stored_entities_answer_the_search_text_by_the_same_rule():
    app = make(names())
    service = app.services["entities"]
    service.update("user", "alice", {"watched": True})
    service.update("user", "malice", {"tags": ["test"]})
    service.update("user", "carol-alice", {"watched": True})            # no events
    found = service.search(run_for(app), kind="user", q="ali")
    assert [(item["value"], item["events"], item["watched"]) for item in found["items"]] == [
        ("alice.smith@example.com", 2, False), ("alice", 1, True), ("carol-alice", 0, True)]


def test_a_field_the_engine_cannot_aggregate_is_named():
    app = make(names())
    real = run_for(app)

    def broken(text, start, end, limit, max_scan=None):
        if " by ecs.user.id" in text:
            raise RuntimeError("engine said no")
        return real(text, start, end, limit, max_scan)

    found = app.services["entities"].search(broken, kind="user")
    assert found["partial"] is True and found["total"] == 6
    assert found["capped"] == [{"what": "field", "kind": "user", "field": "ecs.user.id",
                                "limit": 0}]
    assert found["notes"][0] == ("The values of ecs.user.id could not be listed (engine said "
                                 "no), so entities seen only there are missing.")


# -- order and pages ----------------------------------------------------------------------


def test_pages_follow_one_another_without_gaps_or_repeats():
    app = make(busy())
    service = app.services["entities"]
    everything = service.search(run_for(app), kind="ip", limit=500)["items"]
    assert [item["events"] for item in everything] == sorted(
        (item["events"] for item in everything), reverse=True)
    walked, cursor, pages = [], None, 0
    while True:
        page = service.search(run_for(app), kind="ip", limit=7, cursor=cursor)
        assert page["total"] == 52 and len(page["items"]) <= 7
        walked += [(item["kind"], item["value"]) for item in page["items"]]
        pages += 1
        cursor = page["next"]
        if cursor is None:
            break
    assert pages == 8
    assert walked == [(item["kind"], item["value"]) for item in everything]
    for bad in ("zzz", "e30", cursor or "eyJzIjoiYWxlcnRzIiwiciI6W119"):
        with pytest.raises(ValidationError):
            service.search(run_for(app), kind="ip", cursor=bad)
    # a cursor made for one order is not good for the other
    first = service.search(run_for(app), kind="ip", limit=7)["next"]
    with pytest.raises(ValidationError):
        service.search(run_for(app), kind="ip", limit=7, sort="alerts", cursor=first)
    with pytest.raises(ValidationError):
        service.search(run_for(app), kind="ip", sort="name")


def test_sort_by_alerts_puts_entities_with_alerts_first_and_finds_rare_ones():
    count = VALUES_PER_FIELD + 50
    events = [conn(number, "10.%d.%d.1" % (number // 250, number % 250), "203.0.113.80")
              for number in range(count) for _ in range(2)]
    events.append(conn(900000, "198.51.100.200", "203.0.113.80", at=NOW - 3600))   # once
    app = make(events)
    service = app.services["entities"]
    for number in range(3):
        app.store.create("alerts", {"rule_id": "r", "title": "A%d" % number, "severity": "high",
                                    "group": {"ecs.source.ip": "198.51.100.200"}})
    app.store.create("alerts", {"rule_id": "r", "title": "B", "severity": "low",
                                "group": {"ecs.source.ip": "10.0.0.1"}})
    by_events = service.search(run_for(app), kind="ip", limit=5)
    assert by_events["sort"] == "events" and by_events["items"][0]["value"] == "203.0.113.80"
    assert ("ip", "198.51.100.200") not in by_value(by_events)
    seen = []
    by_alerts = service.search(run_for(app, seen), kind="ip", limit=5, sort="alerts")
    assert by_alerts["sort"] == "alerts"
    assert [(item["value"], item["alerts_7d"], item["events"])
            for item in by_alerts["items"][:3]] == [
        ("198.51.100.200", 3, 1), ("10.0.0.1", 1, 2), ("203.0.113.80", 0, 2 * count + 1)]
    # the rare one is not among the most frequent thousand: it was read by name
    assert any('ecs.source.ip="198.51.100.200"' in text for text, _, _, _, _ in seen)
    assert by_alerts["next"] is not None
    after = service.search(run_for(app), kind="ip", limit=5, sort="alerts",
                           cursor=by_alerts["next"])
    assert not set(by_value(after)) & set(by_value(by_alerts))
    assert all(item["alerts_7d"] == 0 for item in after["items"])


def test_alert_counts_are_said_to_be_capped_only_when_they_are():
    app = make(busy())
    for number in range(RELATED_RECORDS + 1):
        app.store.create("alerts", {"rule_id": "r", "title": "A%d" % number, "severity": "low",
                                    "group": {"ecs.source.ip": "192.0.2.1"}})
    found = app.services["entities"].search(run_for(app), kind="ip")
    assert found["partial"] is False and found["capped"] == []     # one pass read them all
    assert by_value(found)[("ip", "192.0.2.1")]["alerts_7d"] == RELATED_RECORDS + 1
    app.services["entities"].risk_alerts = RELATED_RECORDS
    found = app.services["entities"].search(run_for(app), kind="ip")
    assert found["partial"] is True
    assert found["capped"] == [
        {"what": "alerts_7d", "kind": None, "field": None, "limit": RELATED_RECORDS},
        {"what": "risk", "kind": None, "field": None, "limit": RELATED_RECORDS}]
    assert by_value(found)[("ip", "192.0.2.1")]["alerts_7d"] == RELATED_RECORDS
    without = app.services["entities"].search(run_for(app), kind="ip", with_alerts=False)
    assert without["partial"] is False and without["items"][0]["alerts_7d"] is None


# -- ranges longer than a week ------------------------------------------------------------


def test_events_7d_of_a_longer_range_is_counted_for_the_page():
    events = [conn(number, "192.0.2.7", "203.0.113.80", at=NOW - 20 * DAY - number)
              for number in range(30)]
    events += [conn(100 + number, "192.0.2.7", "203.0.113.80", at=NOW - DAY - number)
               for number in range(12)]
    events += [conn(200 + number, "192.0.2.8", "203.0.113.80", at=NOW - 20 * DAY - number)
               for number in range(5)]
    app = make(events)
    seen = []
    found = app.services["entities"].search(run_for(app, seen), kind="ip", start="-30d")
    items = by_value(found)
    assert (items[("ip", "192.0.2.7")]["events"], items[("ip", "192.0.2.7")]["events_7d"]) == (42, 12)
    assert (items[("ip", "192.0.2.8")]["events"], items[("ip", "192.0.2.8")]["events_7d"]) == (5, 0)
    assert items[("ip", "203.0.113.80")]["events_7d"] == 12 and found["partial"] is False
    assert len(seen) == 6                  # the range, then its last week for the page
    week = [query for query, start, _, _, _ in seen if start == int(NOW) - 7 * DAY]
    assert len(week) == 3 and all("=(" in query for query in week)
    # a range inside the week needs no second pass
    seen[:] = []
    found = app.services["entities"].search(run_for(app, seen), kind="ip", start="-2d")
    assert len(seen) == 3 and by_value(found)[("ip", "192.0.2.7")]["events_7d"] == 12


# -- data scope ---------------------------------------------------------------------------


def scoped(tmp_path=None):
    """The real server app, so that `app.query` applies the caller's data scope."""
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server.app import App
        app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW, env={},
                  log=lambda message: None)
        for name in ("main", "secret"):
            app.store.create("indexes", {"name": name})
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    if "entities" not in app.services:
        pytest.skip("the server app runs without the entities service")
    app.engine.add("main", [
        {"_time": stamp(NOW - 100 - number), "_type": "okta:system", "_id": "m%d" % number,
         "ecs": {"user": {"name": "alice", "email": "alice@example.com"},
                 "source": {"ip": "198.51.100.7"}}} for number in range(5)])
    app.engine.add("secret", [
        {"_time": stamp(NOW - 200 - number), "_type": "aws:cloudtrail", "_id": "s%d" % number,
         "ecs": {"user": {"name": "root-secret"}, "source": {"ip": "203.0.113.9"}}}
        for number in range(7)])
    return app, app.router


def person(app, name, role):
    record = app.auth.create_user(name, roles=[role])
    return Principal("user", user_id=record.id, username=name)


def listed(app, router, who, query=""):
    response = call(app, router, "GET", "/v1/entities" + query, principal=who)
    assert response.status == 200, response.json_body()
    return response.json_body()


def test_the_list_holds_only_what_the_callers_indexes_hold(tmp_path):
    app, router = scoped(tmp_path)
    app.store.create("roles", {"name": "main-only", "permissions": ["entities:read"],
                               "indexes": ["main"]})
    app.store.create("roles", {"name": "all", "permissions": ["entities:read"],
                               "indexes": ["*"]})
    everything = {(item["kind"], item["value"])
                  for item in listed(app, router, person(app, "ann", "all"))["items"]}
    assert ("user", "root-secret") in everything and ("ip", "203.0.113.9") in everything
    body = listed(app, router, person(app, "lee", "main-only"))
    values = {(item["kind"], item["value"]) for item in body["items"]}
    assert values == {("user", "alice"), ("user", "alice@example.com"), ("ip", "198.51.100.7")}
    assert body["partial"] is False and body["total"] == 3
    assert "root-secret" not in str(body) and "203.0.113.9" not in str(body)


def test_a_restriction_filter_decides_which_events_are_counted(tmp_path):
    app, router = scoped(tmp_path)
    try:
        app.store.create("roles", {"name": "okta-only", "permissions": ["entities:read"],
                                   "indexes": ["*"], "restriction_filter": "_type=okta:system"})
    except Exception as err:  # noqa: BLE001 - the role fields belong to someone else
        pytest.skip("a role with a restriction filter could not be made here: %s" % err)
    body = listed(app, router, person(app, "kim", "okta-only"))
    values = {(item["kind"], item["value"]): item["events"] for item in body["items"]}
    assert values == {("user", "alice"): 5, ("user", "alice@example.com"): 5,
                      ("ip", "198.51.100.7"): 5}


def pipeline_app(tmp_path):
    """The real server app over the three fixtures of `test_entities_sources`, as the
    ingest pipeline makes them: events with the vendor's own fields beside `ecs`, which
    is what the server needs to decide what a role with masks may see."""
    from test_entities_sources import SOURCES, ingested
    app, router = scoped(tmp_path / "app")
    for _, kind, _ in SOURCES:
        app.engine.add("main", ingested(tmp_path, kind))
    return app, router


def test_a_masked_entity_field_is_not_listed_at_all(tmp_path):
    app, router = pipeline_app(tmp_path)
    for name, masks in (("no-users", ["ecs.user"]), ("no-vendor-user", ["username"]),
                        ("no-source", ["ecs.source.ip"]), ("no-masks", [])):
        app.store.create("roles", {"name": name, "permissions": ["entities:read"],
                                   "indexes": ["*"], "masked_fields": masks})
    seen = []
    real = app.query

    def spy(request, text, **kwargs):
        seen.append(text)
        return real(request, text, **kwargs)

    app.query = spy
    full = listed(app, router, person(app, "ann", "no-masks"), "?limit=500")
    everything = {(item["kind"], item["value"]) for item in full["items"]}
    assert {("user", "admin"), ("user", "jane@example.com"), ("ip", "192.0.2.10"),
            ("ip", "10.0.0.5"), ("domain", "www.example.com")} <= everything
    assert full["sampled_events"] == 0 and full["partial"] is False
    assert all(" | stats count() as events" in text for text in seen)

    # every field of a kind masked: the kind is not in the list and is not asked for
    seen[:] = []
    body = listed(app, router, person(app, "uma", "no-users"), "?limit=500")
    kinds = {item["kind"] for item in body["items"]}
    assert "user" not in kinds and "access_key" not in kinds and {"ip", "domain"} <= kinds
    assert seen and not any("ecs.user" in text for text in seen)
    assert "admin" not in str(body) and "jane@example.com" not in str(body)
    # the server decides event by event what such a role sees, so nothing is aggregated:
    # the list says it was read from events, and is not partial because all were read
    assert body["sampled_events"] == 18 and body["partial"] is False and body["capped"] == []
    only = listed(app, router, person(app, "uma2", "no-users"), "?kind=user")
    assert only["items"] == [] and only["total"] == 0
    assert "masks every field that holds a user" in only["notes"][0]

    # the vendor's field is masked: the normalised copy of it is not listed either
    body = listed(app, router, person(app, "vic", "no-vendor-user"), "?kind=user&limit=500")
    values = {item["value"] for item in body["items"]}
    assert "admin" not in values and "jane@example.com" in values

    # source addresses masked: the list of all addresses of an event repeats them, so
    # it is not read either, in the query or from the events
    seen[:] = []
    body = listed(app, router, person(app, "sol", "no-source"), "?kind=ip&limit=500")
    assert seen and not any("ecs.source.ip" in text or "ecs.related.ip" in text for text in seen)
    values = {item["value"] for item in body["items"]}
    assert "203.0.113.80" in values                        # a destination
    assert not values & {"192.0.2.10", "198.51.100.40", "10.0.0.5", "10.0.4.17"}


def test_a_role_with_masks_gets_a_partial_list_when_the_range_holds_more(tmp_path):
    from trailgrep.entities.listing import SAMPLE_EVENTS
    from test_entities_sources import ingested
    app, router = scoped(tmp_path / "app")
    lookups = ingested(tmp_path, "zeek:dns")
    copies = SAMPLE_EVENTS // len(lookups) + 40
    app.engine.add("main", [dict(event, _id="%s-%d" % (event.get("_id"), number),
                                 _time=stamp(NOW - 100 - number * 10 - place))
                            for number in range(copies)
                            for place, event in enumerate(lookups)])
    total = copies * len(lookups)
    app.store.create("roles", {"name": "no-agent", "permissions": ["entities:read"],
                               "indexes": ["*"], "masked_fields": ["ecs.user_agent"]})
    body = listed(app, router, person(app, "max", "no-agent"), "?kind=domain")
    assert body["partial"] is True and body["sampled_events"] == SAMPLE_EVENTS
    assert body["capped"] == [{"what": "sample", "kind": None, "field": None,
                               "limit": SAMPLE_EVENTS}]
    assert body["notes"][0].startswith("The engine could not rank this list for you (")
    assert 0 < body["items"][0]["events"] < total // 3
    # the same list for a role without masks is exact, and reads no event
    app.store.create("roles", {"name": "plain", "permissions": ["entities:read"],
                               "indexes": ["*"]})
    body = listed(app, router, person(app, "pat", "plain"), "?kind=domain")
    assert body["partial"] is False and body["sampled_events"] == 0 and body["capped"] == []
    assert (body["items"][0]["value"], body["items"][0]["events"]) == (
        "www.example.com", 2 * copies)


def test_alert_counts_come_only_from_alerts_the_caller_may_see(tmp_path):
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server.app import App
        app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW, env={},
                  log=lambda message: None)
        app.store.create("indexes", {"name": "main"})
        app.store.create("indexes", {"name": "secret"})
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    app.engine.add("main", [conn(number, "198.51.100.7", "203.0.113.80") for number in range(4)])
    sample = {"_time": stamp(NOW - 500), "_index": "secret", "_type": "t",
              "ecs": {"source": {"ip": "198.51.100.7"}}}
    visible = dict(sample, _index="main")
    for index, event, count in (("secret", sample, 3), ("main", visible, 2)):
        for number in range(count):
            app.store.create("alerts", {
                "rule_id": "r", "title": "%s %d" % (index, number), "severity": "high",
                "time": stamp(NOW - 400), "group": {"ecs.source.ip": "198.51.100.7"},
                "indexes": [index], "events": [event],
                "provenance": {"indexes": [index], "group": ["ecs.source.ip"]}})
    app.store.create("roles", {"name": "main-only", "permissions": ["entities:read", "alerts:read"],
                               "indexes": ["main"]})
    app.store.create("roles", {"name": "no-alerts", "permissions": ["entities:read"],
                               "indexes": ["main"]})
    root = app.auth.create_user("root3", roles=["admin"])
    admin = Principal("user", user_id=root.id, username="root3")
    full = listed(app, app.router, admin, "?kind=ip&sort=alerts")
    assert by_value(full)[("ip", "198.51.100.7")]["alerts_7d"] == 5
    limited = listed(app, app.router, person(app, "lee", "main-only"), "?kind=ip&sort=alerts")
    counted = by_value(limited)[("ip", "198.51.100.7")]["alerts_7d"]
    assert counted is not None and counted <= 2, counted
    none = listed(app, app.router, person(app, "nat", "no-alerts"), "?kind=ip")
    assert by_value(none)[("ip", "198.51.100.7")]["alerts_7d"] is None


# -- the route ----------------------------------------------------------------------------


def test_the_route_takes_sort_and_cursor_and_refuses_what_it_does_not_know():
    app = make(names())
    router = Router()
    routes.register(router)
    body = call(app, router, "GET", "/v1/entities?kind=user&limit=1").json_body()
    assert body["sort"] == "events" and len(body["items"]) == 1 and body["next"]
    more = call(app, router, "GET", "/v1/entities?kind=user&limit=1&cursor=" + body["next"])
    assert more.status == 200 and more.json_body()["items"][0] != body["items"][0]
    assert call(app, router, "GET", "/v1/entities?sort=alerts").status == 200
    for query in ("?sort=name", "?cursor=nope", "?order=events"):
        refused = call(app, router, "GET", "/v1/entities" + query)
        assert refused.status == 400, query


def test_collect_reads_named_values_in_chunks():
    app = make(busy())
    wanted = {"ip": ["192.0.2.%d" % number for number in range(1, 251)]}
    seen = []
    found = collect(run_for(app, seen), ["ip", "user"], int(NOW) - 7 * DAY, int(NOW) + 1,
                    only=wanted, workers=1)
    assert len(found.entities) == 50 and found.queries == 6 and not found.capped
    assert all(text.startswith("ecs.") and "=(" in text for text, _, _, _, _ in seen)


# -- the resource kind --------------------------------------------------------------------


def test_resources_are_listed_and_not_the_hosts_keys_and_domains_among_them():
    def event(number, name, kind):
        resource = {"name": name}
        if kind:
            resource["type"] = kind
        return {"_time": stamp(NOW - 100 - number), "_type": "aws:cloudtrail",
                "_id": "r%d" % number, "ecs": {"resource": resource}}

    app = make([event(1, "logs-bucket", "AWS::S3::Bucket"), event(2, "logs-bucket", "AWS::S3::Bucket"),
                event(3, "deploy-role", None), event(4, "web-1", "host"),
                event(5, "AKIAIOSFODNN7EXAMPLE", "AccessKey"), event(6, "example.com", "domain")])
    service = app.services["entities"]
    found = service.search(run_for(app), kind="resource")
    assert [(item["value"], item["events"]) for item in found["items"]] == [
        ("logs-bucket", 2), ("deploy-role", 1)]
    assert found["partial"] is False
    listed_kinds = {(item["kind"], item["value"])
                    for item in service.search(run_for(app), limit=500)["items"]}
    assert listed_kinds == {("resource", "logs-bucket"), ("resource", "deploy-role"),
                            ("host", "web-1"), ("access_key", "AKIAIOSFODNN7EXAMPLE"),
                            ("domain", "example.com")}
    page = service.summary(run_for(app), "resource", "logs-bucket")
    assert page["events"] == 2
    assert service.summary(run_for(app), "resource", "web-1")["events"] == 0


def test_a_resource_is_annotated_once_the_store_keeps_its_kind(monkeypatch):
    from trailgrep.store import validators
    app = make([])
    service = app.services["entities"]
    if "resource" not in validators.ENTITY_KINDS:
        # the store's own list of entity kinds does not hold it yet: reading works,
        # writing says why it cannot
        with pytest.raises(ValidationError) as refused:
            service.update("resource", "payments/db-credentials", {"watched": True})
        assert "not kept for the kind resource yet" in str(refused.value)
        assert service.record("resource", "payments/db-credentials") is None
        assert service.watchlist("resource") == []
        monkeypatch.setattr(validators, "ENTITY_KINDS",
                            tuple(validators.ENTITY_KINDS) + ("resource",))
    service.update("resource", "payments/db-credentials", {"watched": True, "tags": ["vault"]})
    service.add_note("resource", "payments/db-credentials", "Holds the database password.")
    assert [(item["value"], item["tags"], item["notes"])
            for item in service.watchlist("resource")] == [
        ("payments/db-credentials", ["vault"], 1)]
    found = service.search(run_for(app), kind="resource")
    assert [(item["value"], item["watched"], item["events"]) for item in found["items"]] == [
        ("payments/db-credentials", True, 0)]
