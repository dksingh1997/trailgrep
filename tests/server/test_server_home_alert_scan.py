"""How many alerts Home reads for its last 14 days and its top entities is a setting,
`TRAILGREP_HOME_ALERT_SCAN`. Home reads that many and no more, and says when it stopped."""

import pytest

from trailgrep.api.http import Request
from trailgrep.auth import Principal
from trailgrep.server import home


class Everything(object):
    scope = None

    def allowed(self, permission, resource=None):
        return True


def entities(app):
    """The top entities as Home makes them for a caller who may read everything."""
    request = Request.build("GET", "/v1/home")
    request.principal = Principal.system()
    request.access = Everything()
    return home._top_entities(app, request)


def alert(number):
    event = {"_index": "prod", "_time": "2026-12-21T11:00:00Z", "user": {"name": "carol"}}
    return {"rule_id": "root-login", "title": "Root login %d" % number, "status": "open",
            "severity": "high", "samples": [event], "provenance": {"indexes": ["prod"]}}


def seed(app, count):
    app.store.create("rules", {"id": "root-login", "name": "Root login", "severity": "high",
                               "status": "active", "query": "user=root"})
    app.services["detect"] = object()
    for number in range(count):
        app.store.create("alerts", alert(number))


def test_the_default_is_the_number_that_was_fixed():
    assert home.ALERT_SCAN == 5000 and home.DEFAULT_ALERT_SCAN == 5000
    assert home.ALERT_SCAN_VARIABLE == "TRAILGREP_HOME_ALERT_SCAN"
    assert home.ALERT_SCAN_RANGE == (1000, 10000000)


@pytest.mark.parametrize("text,room", [
    (None, 5000), ("", 5000), ("many", 5000), ("2.5", 5000),
    ("2500", 2500), ("5", 1000), ("-1", 1000), ("99999999999", 10000000),
])
def test_the_alerts_home_reads_are_a_setting_with_a_range(monkeypatch, text, room):
    if text is None:
        monkeypatch.delenv("TRAILGREP_HOME_ALERT_SCAN", raising=False)
    else:
        monkeypatch.setenv("TRAILGREP_HOME_ALERT_SCAN", text)
    assert home._whole_number(home.ALERT_SCAN_VARIABLE, home.DEFAULT_ALERT_SCAN,
                              *home.ALERT_SCAN_RANGE) == room


def test_home_reads_as_many_alerts_as_the_setting_says_and_says_that_it_stopped(
        app, admin, monkeypatch):
    """23 alerts and room for 20: the 14 days hold 20, and the panel says it was cut."""
    monkeypatch.setattr(home, "ALERT_SCAN", 20)
    seed(app, 23)
    seen = admin.get("/v1/home").json_body()
    assert seen["alerts"]["total_14d"] == 20 and seen["alerts"]["truncated"] is True
    assert sum(day["high"] for day in seen["alerts"]["days"]) == 20
    assert entities(app)["truncated"] is True       # the top entities read the same many
    # the open alerts are counted by the store for this caller: all 23
    assert seen["alerts"]["open"]["high"] == 23


def test_exactly_as_many_alerts_as_home_reads_is_whole(app, admin, monkeypatch):
    monkeypatch.setattr(home, "ALERT_SCAN", 23)
    seed(app, 23)
    seen = admin.get("/v1/home").json_body()
    assert seen["alerts"]["total_14d"] == 23 and seen["alerts"]["truncated"] is False
    assert entities(app)["truncated"] is False


def named(number, user, address):
    """An alert that names a user and an address."""
    made = alert(number)
    made["entities"] = [{"kind": "user", "value": user}, {"kind": "ip", "value": address}]
    return made


def test_the_top_entities_count_the_alerts_home_reads_and_no_others(app, admin, monkeypatch):
    """Three alerts name zed, and twenty newer ones name ada. Home reads the newest
    first. With room for twenty it counts ada's twenty and none of zed's, and says that
    it stopped; with room for one more, one of zed's; with room for all, all three."""
    app.services["detect"] = object()
    for number in range(23):
        old = number < 3
        app.store.create("alerts", named(number, "zed" if old else "ada",
                                         "198.51.100.7" if old else "203.0.113.9"))
    ada, zed = {"value": "ada", "alerts": 20}, {"value": "zed", "alerts": 3}
    monkeypatch.setattr(home, "ALERT_SCAN", 20)
    found = entities(app)
    assert found["users"] == [ada] and found["truncated"] is True
    assert found["ips"] == [{"value": "203.0.113.9", "alerts": 20}]
    monkeypatch.setattr(home, "ALERT_SCAN", 21)
    found = entities(app)
    assert found["users"] == [ada, {"value": "zed", "alerts": 1}] and found["truncated"] is True
    monkeypatch.setattr(home, "ALERT_SCAN", 23)
    found = entities(app)
    assert found["users"] == [ada, zed] and found["truncated"] is False
    assert found["ips"] == [{"value": "203.0.113.9", "alerts": 20},
                            {"value": "198.51.100.7", "alerts": 3}]
    # the panel of the Home page is the same read
    assert admin.get("/v1/home").json_body()["alerts"]["total_14d"] == 23
