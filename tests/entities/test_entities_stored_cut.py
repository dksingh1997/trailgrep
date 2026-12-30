"""The watchlist and the entity list read the stored entity records to the last one, or
the list says that it read a part.

A record is kept for every entity somebody gave a note, a tag or the watch flag. Both
reads used to take one page of them, the newest 1,000, and drop the rest without a word.
With one record more the watchlist (`GET /v1/entities?watched=true`) lost every watched
entity whose record was older, still answering `total` = what it showed, and the entity
list gave such an entity `watched: false` and a risk score without the watchlist line
while its page gave the score with it. docs/site/triage/entities.md: "wherever a person
sees an entity (in the list, on its page or on the watchlist), it has the same score".
"""

from trailgrep.api import Router
from trailgrep.api.routes import entities as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.entities import manager
from trailgrep.entities import service as entity_service
from trailgrep.store.records import timestamp

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
VIP = "192.0.2.4"


def _conn(number, source):
    return {"_time": timestamp(NOW - 60 - number), "_type": "zeek:conn", "_id": "c%06d" % number,
            "ecs": {"source": {"ip": source}, "destination": {"ip": "203.0.113.80"}}}


def _app():
    app = FakeApp(now=lambda: NOW)
    app.store.clock = lambda: NOW - 3600
    app.engine.add("main", [_conn(number, VIP) for number in range(5)])
    app.services["entities"] = entity_service.create(app)
    router = Router()
    routes.register(router)
    return app, app.services["entities"], router


def _run(app):
    def run(text, start, end, limit, max_scan=None):
        return app.query(Principal.system(), text, start=start, end=end, limit=limit,
                         max_scan=max_scan)
    return run


def _address(number):
    return "198.51.%d.%d" % (number // 250, number % 250 + 1)


def _tag_others(app, service, count, first=0):
    """`count` other addresses that analysts tagged later: one stored record each."""
    with app.store.transaction():
        for number in range(first, first + count):
            service.update("ip", _address(number), {"tags": ["scanner"]})


def _row(found, value=VIP):
    return [item for item in found["items"] if item["value"] == value][0]


def test_the_watchlist_holds_every_watched_entity():
    app, service, router = _app()
    service.update("ip", VIP, {"watched": True})          # watched first
    _tag_others(app, service, 999)                         # 1,000 stored records in all
    before = call(app, router, "GET", "/v1/entities?watched=true").json_body()
    assert [item["value"] for item in before["items"]] == [VIP] and before["total"] == 1

    _tag_others(app, service, 1, first=999)                # one more record: 1,001
    assert app.store.count("entities") == 1001
    assert app.store.count("entities", {"watched": True}) == 1
    after = call(app, router, "GET", "/v1/entities?watched=true").json_body()
    assert after == before, "1 entity is watched and the watchlist answers %r" % (after,)


def test_the_watchlist_is_not_held_to_the_number_of_records_the_list_reads():
    """Every watched entity is on the watchlist, of every kind or of one, however many
    records are stored and however few the list would read."""
    app, service, router = _app()
    watched = [_address(number) for number in range(0, 1300, 2)]
    with app.store.transaction():
        for number in range(1300):
            service.update("ip", _address(number), {"watched": number % 2 == 0})
        service.update("user", "alice", {"watched": True})
        service.update("user", "bob", {"tags": ["contractor"]})
    service.stored_records = 10
    everything = call(app, router, "GET", "/v1/entities?watched=true").json_body()
    assert sorted(item["value"] for item in everything["items"]) == sorted(watched + ["alice"])
    assert everything["total"] == 651 and everything["next"] is None
    only_ips = call(app, router, "GET", "/v1/entities?watched=true&kind=ip").json_body()
    assert sorted(item["value"] for item in only_ips["items"]) == sorted(watched)
    users = service.watchlist("user")
    assert [(item["value"], item["watched"], item["events"]) for item in users] == [
        ("alice", True, None)]
    assert service.watchlist("domain") == []


def test_the_list_and_the_page_give_a_watched_entity_the_same_score():
    app, service, router = _app()
    service.update("ip", VIP, {"watched": True, "tags": ["crown-jewel"]})
    _tag_others(app, service, 1000)
    page = service.summary(_run(app), "ip", VIP)
    assert page["watched"] is True and page["risk"]["score"] == 10      # the watchlist line
    found = service.search(_run(app), kind="ip", q=VIP)
    row = _row(found)
    assert (row["watched"], row["risk"]["score"], row["tags"]) == (True, 10, ["crown-jewel"]), (
        "page: watched=%r score=%d; list row: watched=%r score=%d, partial=%r, notes=%r"
        % (page["watched"], page["risk"]["score"], row["watched"], row["risk"]["score"],
           found.get("partial"), found.get("notes")))
    assert found["partial"] is False and found["capped"] == []
    # The risk order lists the watched entity as well: it is one that can score.
    ranked = service.search(_run(app), sort="risk")
    assert [(item["value"], item["risk"]["score"]) for item in ranked["items"]] == [(VIP, 10)]


def test_more_stored_records_than_the_list_reads_is_said_and_the_score_stays_right():
    app, service, router = _app()
    service.update("ip", VIP, {"watched": True, "tags": ["crown-jewel"]})
    _tag_others(app, service, 40)
    service.stored_records = 40
    found = service.search(_run(app), kind="ip", q=VIP)
    row = _row(found)
    assert (row["watched"], row["risk"]["score"]) == (True, 10)
    assert found["partial"] is True
    assert found["capped"] == [{"what": "stored", "kind": None, "field": None, "limit": 40}]
    assert any("More than 40 entities" in note for note in found["notes"])
    ranked = service.search(_run(app), sort="risk")
    assert [(item["value"], item["risk"]["score"]) for item in ranked["items"]] == [(VIP, 10)]
    assert ranked["partial"] is True
    # Exactly as many records as the list reads: whole, and nothing is said.
    service.stored_records = 41
    whole = service.search(_run(app), kind="ip", q=VIP)
    assert whole["partial"] is False and whole["capped"] == []
    assert _row(whole)["tags"] == ["crown-jewel"]
    # Through the route, and for a caller who may not read notes: no record is read.
    service.stored_records = 40
    listed = call(app, router, "GET", "/v1/entities?kind=ip&q=" + VIP).json_body()
    assert listed["partial"] is True and _row(listed)["watched"] is True
    without = service.search(_run(app), kind="ip", q=VIP, with_stored=False)
    assert without["partial"] is False and _row(without)["watched"] is False


def test_the_scan_is_a_setting_with_a_default_and_a_range(monkeypatch):
    assert manager.STORED_SCAN_VARIABLE == "TRAILGREP_ENTITIES_STORED_SCAN"
    monkeypatch.delenv(manager.STORED_SCAN_VARIABLE, raising=False)
    assert manager._stored_scan() == manager.DEFAULT_STORED_SCAN == 20000
    for text, expected in (("5000", 5000), (" 1000 ", 1000), ("999", 1000), ("0", 1000),
                           ("-3", 1000), ("5000000", 1000000), ("all", 20000), ("", 20000),
                           ("2.5", 20000)):
        monkeypatch.setenv(manager.STORED_SCAN_VARIABLE, text)
        assert manager._stored_scan() == expected, text
    app, service, router = _app()
    assert service.stored_records == manager.STORED_SCAN
