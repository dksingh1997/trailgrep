"""`GET /v1/connections` does its expensive work once per source type, not once per
connection: the rule pack offers and the count of active rules."""

import time

import trailgrep.detect.offers as offers

TYPES = ["custom:json", "suricata:eve", "github:audit", "k8s:audit"]
COUNT = 40


def connect(api, count=COUNT):
    made = []
    for number in range(count):
        reply = api("POST", "/v1/connections", {
            "source_type": TYPES[number % len(TYPES)], "method": "push",
            "name": "Source %02d" % number, "skip_checks": True})
        assert reply.status == 201, reply.json_body()
        made.append(reply.json_body()["id"])
    return made


def counted(monkeypatch, svc):
    calls = {"offers": [], "rules": 0, "packs": 0}
    real = offers.pack_offers

    def pack_offers(store, source_types, root=None, refresh=False):
        calls["offers"].append(list(source_types))
        return real(store, source_types, root, refresh)

    monkeypatch.setattr(offers, "pack_offers", pack_offers)
    read = svc.store.list_all

    def list_all(kind, *args, **kwargs):
        if kind == "rules":
            calls["rules"] += 1
        if kind == "rule_packs":
            calls["packs"] += 1
        return read(kind, *args, **kwargs)

    monkeypatch.setattr(svc.store, "list_all", list_all)
    return calls


def test_a_page_of_connections_asks_for_offers_once_per_source_type(api, svc, monkeypatch):
    connect(api)
    calls = counted(monkeypatch, svc)
    page = api("GET", "/v1/connections?limit=100").json_body()
    assert page["total"] == COUNT and len(page["items"]) == COUNT
    assert sorted(found[0] for found in calls["offers"]) == sorted(TYPES)
    assert calls["rules"] <= 1 and calls["packs"] <= 1   # the stored rules, read once
    # Every connection still carries the offer of its own source type.
    by_type = {}
    for item in page["items"]:
        by_type.setdefault(item["source_type"], []).append(item["rules"])
    assert sorted(by_type) == sorted(TYPES)
    for source_type, cards in by_type.items():
        assert len(cards) == COUNT // len(TYPES)
        assert all(card == cards[0] for card in cards)
        assert set(cards[0]) == {"available", "active", "pack_id", "packs"}
    assert by_type["github:audit"][0]["pack_id"] == "github"
    assert by_type["k8s:audit"][0]["pack_id"] == "kubernetes"
    assert by_type["github:audit"][0]["packs"][0]["turn_on"]["path"] == \
        "/v1/rule-packs/github/install"
    # A view is its own object: changing one card does not change its neighbour's.
    first, second = [item["rules"] for item in page["items"]
                     if item["source_type"] == "github:audit"][:2]
    first["pack_id"] = "changed"
    assert second["pack_id"] == "github"


def test_the_single_view_gives_the_same_card_as_the_list(api, svc):
    made = connect(api, 4)
    page = api("GET", "/v1/connections").json_body()
    listed = {item["id"]: item["rules"] for item in page["items"]}
    for connection_id in made:
        one = api("GET", "/v1/connections/%s" % connection_id).json_body()
        assert one["rules"] == listed[connection_id]


def test_listing_forty_connections_stays_fast(api, svc, monkeypatch):
    """The shipped rules are read from disk once (about two seconds, by the first caller
    after a start); after that a page must not pay for its length in rule passes."""
    connect(api)
    api("GET", "/v1/connections?limit=100")          # reads the rule packs from disk
    started = time.perf_counter()
    page = api("GET", "/v1/connections?limit=100").json_body()
    forty = time.perf_counter() - started
    assert len(page["items"]) == COUNT
    started = time.perf_counter()
    few = api("GET", "/v1/connections?limit=4").json_body()
    four = time.perf_counter() - started
    assert len(few["items"]) == 4 and few["next"]
    assert forty < 1.5, "a page of %d connections took %.2f s" % (COUNT, forty)
    # Ten times the connections of the same four source types costs well under ten
    # times as much: the per-type work is shared. (Generous, for a busy test machine.)
    assert forty < max(0.25, four * 6), (forty, four)
    # With a status filter every connection is looked at; that is one answer per type too.
    calls = counted(monkeypatch, svc)
    healthy = api("GET", "/v1/connections?status=waiting").json_body()
    assert healthy["total"] == len(healthy["items"])
    assert len(calls["offers"]) <= len(TYPES)


def test_a_started_service_reads_the_rule_packs_ahead_of_any_request(svc, monkeypatch):
    """`pack_offers` looks at the packs on disk again when its copy is 30 seconds old.
    The scheduler does that more often, so a list request never has to."""
    from trailgrep.connections import service as services
    asked = []
    real = offers.pack_offers

    def pack_offers(store, source_types, root=None, refresh=False):
        asked.append((list(source_types), refresh))
        return real(store, source_types, root, refresh)

    monkeypatch.setattr(offers, "pack_offers", pack_offers)
    monkeypatch.setattr(services, "_OFFERS_WARMED", {})
    assert services.OFFERS_WARM_SECONDS < offers.KEEP_SECONDS
    assert svc.keep_offers_warm(1000.0) is True
    assert asked == [(["-"], True)]                    # read from disk now, for no source
    assert svc.keep_offers_warm(1000.0 + services.OFFERS_WARM_SECONDS - 1) is False
    assert svc.keep_offers_warm(1000.0 + services.OFFERS_WARM_SECONDS) is True
    assert len(asked) == 2

    # A failure to read ahead is logged and never stops a tick.
    def broken(store, source_types, root=None, refresh=False):
        raise RuntimeError("no rules folder")
    monkeypatch.setattr(offers, "pack_offers", broken)
    assert svc.keep_offers_warm(5000.0) is False
