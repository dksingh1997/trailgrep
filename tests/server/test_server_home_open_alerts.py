"""The open alerts on Home, for a caller whose role reads some indexes only.

Such a caller is counted alert by alert. The count used to stop after the newest 5,000
open alerts and say nothing: three open critical alerts behind 5,000 newer ones that the
caller may not read were shown as none, and "Needs attention" was empty. Every open
alert is read now, and a count that does stop (`TRAILGREP_HOME_OPEN_ALERT_SCAN`) says
that it is a lower bound, in the alerts panel and in the item."""

import pytest
from server_testlib import PASSWORD, Client, stamp

from trailgrep.server import home


def alert(index, severity, title, status="open"):
    event = {"_index": index, "_time": stamp(0), "user": {"name": "carol"}}
    return {"rule_id": "root-login", "title": title, "status": status, "severity": severity,
            "samples": [event], "provenance": {"indexes": [index]}}


@pytest.fixture
def pat(app, admin):
    """Someone who may read the alerts of the index `prod` and of no other."""
    app.store.create("rules", {"id": "root-login", "name": "Root login", "severity": "high",
                               "status": "active", "query": "user=root"})
    app.services["detect"] = object()
    made = admin.post("/v1/roles", {"name": "prod-alerts", "permissions": ["alerts:read"],
                                    "indexes": ["prod"]})
    assert made.status == 201, made.data()
    created = admin.post("/v1/users", {"username": "pat", "password": PASSWORD,
                                       "roles": ["prod-alerts"]})
    assert created.status == 201, created.data()
    client = Client(app)
    assert client.login("pat").status == 200
    return client


def seed(app, clock, newer, older=3):
    """`older` open critical alerts on `prod`, then `newer` open high alerts on `lab`."""
    for number in range(older):
        app.store.create("alerts", alert("prod", "critical", "Root login on prod %d" % number))
    clock.advance(60)
    for number in range(newer):
        app.store.create("alerts", alert("lab", "high", "Root login on lab %d" % number))


def attention(found):
    return [item for item in found["needs_attention"]["items"] if item["kind"] == "alerts"]


def test_open_alerts_behind_5000_newer_ones_are_still_counted(app, admin, clock, pat):
    """5,003 open alerts, the three that pat may read are the oldest."""
    assert home.ALERT_SCAN == 5000
    seed(app, clock, newer=home.ALERT_SCAN)
    seen = pat.get("/v1/home").json_body()
    assert seen["alerts"]["open"] == {"critical": 3, "high": 0, "medium": 0, "low": 0,
                                      "info": 0}
    assert seen["alerts"]["open_truncated"] is False
    item, = attention(seen)
    assert item["title"] == "3 open critical and high alerts"
    assert item["detail"] == "3 critical, 0 high"
    assert item["count"] == 3 and item["at_least"] is False
    assert item["since"] is not None
    # an administrator reads every index: the store counts for them
    everything = admin.get("/v1/home").json_body()
    assert everything["alerts"]["open"]["critical"] == 3
    assert everything["alerts"]["open"]["high"] == home.ALERT_SCAN
    assert everything["alerts"]["open_truncated"] is False
    assert attention(everything)[0]["title"] == "5003 open critical and high alerts"


def test_a_count_that_stopped_early_says_that_it_is_a_lower_bound(app, admin, clock, pat,
                                                                  monkeypatch):
    """With room for 20 alerts and 23 open, the three pat may read are not reached. Home
    does not say "none": the panel says the count was cut, and the item stays."""
    monkeypatch.setattr(home, "OPEN_SCAN", 20)
    seed(app, clock, newer=20)
    seen = pat.get("/v1/home").json_body()
    assert seen["alerts"]["open"]["critical"] == 0
    assert seen["alerts"]["open_truncated"] is True
    item, = attention(seen)
    assert item["title"] == "Open critical and high alerts were not all counted"
    assert item["at_least"] is True and item["count"] == 0
    assert item["detail"] == ("0 critical, 0 high among the newest 20 open alerts. Older "
                              "open alerts were not counted: open the alert list to see "
                              "them all.")
    # the store counts for a caller who reads everything, whatever the room
    everything = admin.get("/v1/home").json_body()
    assert everything["alerts"]["open_truncated"] is False
    assert attention(everything)[0]["title"] == "23 open critical and high alerts"
    assert attention(everything)[0]["at_least"] is False


def test_a_cut_count_that_found_some_says_at_least(app, clock, pat, monkeypatch):
    monkeypatch.setattr(home, "OPEN_SCAN", 20)
    seed(app, clock, newer=19)
    clock.advance(60)
    app.store.create("alerts", alert("prod", "high", "Newest on prod"))
    seen = pat.get("/v1/home").json_body()
    assert seen["alerts"]["open"]["high"] == 1 and seen["alerts"]["open"]["critical"] == 0
    assert seen["alerts"]["open_truncated"] is True
    item, = attention(seen)
    assert item["title"] == "At least 1 open critical and high alerts"
    assert item["severity"] == "high" and item["at_least"] is True


def test_exactly_as_many_open_alerts_as_there_is_room_for_is_whole(app, clock, pat,
                                                                   monkeypatch):
    monkeypatch.setattr(home, "OPEN_SCAN", 20)
    seed(app, clock, newer=17)
    seen = pat.get("/v1/home").json_body()
    assert seen["alerts"]["open"]["critical"] == 3
    assert seen["alerts"]["open_truncated"] is False
    assert attention(seen)[0]["title"] == "3 open critical and high alerts"


def test_both_panels_show_one_count_read_once(app, clock, pat, monkeypatch):
    """The alerts panel and the "needs attention" item say the same numbers: the open
    alerts are counted once for a request."""
    seed(app, clock, newer=5)
    app.store.create("alerts", alert("prod", "low", "Low on prod"))
    app.store.create("alerts", alert("prod", "high", "Closed on prod", status="closed"))
    calls = []
    plain = home._open_alerts

    def counted(*args):
        calls.append(1)
        return plain(*args)

    monkeypatch.setattr(home, "_open_alerts", counted)
    seen = pat.get("/v1/home").json_body()
    assert len(calls) == 1
    assert seen["alerts"]["open"] == {"critical": 3, "high": 0, "medium": 0, "low": 1,
                                      "info": 0}
    assert attention(seen)[0]["count"] == 3


def test_an_answer_never_shows_the_count_of_an_earlier_one(app, clock, pat):
    """The count is kept for one answer only, also when one request object is asked
    twice, as a caller inside the server may do."""
    from trailgrep.api.http import Request
    from trailgrep.auth import Principal

    class Everything(object):
        scope = None

        def allowed(self, permission, resource=None):
            return True

    request = Request.build("GET", "/v1/home")
    request.principal = Principal.system()
    request.access = Everything()
    seed(app, clock, newer=2)
    assert home.home(app, request)["alerts"]["open"]["critical"] == 3
    app.store.create("alerts", alert("prod", "critical", "One more on prod"))
    again = home.home(app, request)
    assert again["alerts"]["open"]["critical"] == 4
    assert attention(again)[0]["count"] == 6


def test_no_open_alert_needs_no_attention(app, clock, pat):
    assert attention(pat.get("/v1/home").json_body()) == []
    app.store.create("alerts", alert("prod", "low", "Low on prod"))
    app.store.create("alerts", alert("lab", "critical", "Critical on lab"))
    seen = pat.get("/v1/home").json_body()
    assert attention(seen) == []                       # low is not urgent, lab is not theirs
    assert seen["alerts"]["open"]["low"] == 1 and seen["alerts"]["open"]["critical"] == 0
    assert seen["alerts"]["open_truncated"] is False


@pytest.mark.parametrize("text,room", [
    (None, 100000), ("", 100000), ("many", 100000), ("2.5", 100000),
    ("2500", 2500), ("5", 1000), ("-1", 1000), ("99999999999", 10000000),
])
def test_the_room_for_open_alerts_is_a_setting_with_a_range(monkeypatch, text, room):
    if text is None:
        monkeypatch.delenv("TRAILGREP_HOME_OPEN_ALERT_SCAN", raising=False)
    else:
        monkeypatch.setenv("TRAILGREP_HOME_OPEN_ALERT_SCAN", text)
    assert home._open_scan() == room
