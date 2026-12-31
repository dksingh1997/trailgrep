"""The alerts one pass reads for the risk scores and for `alerts_7d` are bounded, the
bound is a setting, and every answer made from a pass that stopped at it says so.

docs/site/triage/entities.md: "A number that does not cover everything is never shown as
the total."

The entity list says it (`partial`, `capped`, `notes`) and so does the page
(`partial_notes`). The watchlist (`GET /v1/entities?watched=true`) is made from the same
pass and said nothing: with more alerts in the week than the pass reads, a watched
entity's `alerts_7d` was a count of the newest alerts only, shown as the count of the
week. And the number of alerts was fixed in the code, so nobody with a busier week than
2,000 alerts could have whole figures.
"""

from trailgrep.api import Router
from trailgrep.api.routes import entities as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.entities import risk
from trailgrep.entities import service as entity_service

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
DAY = 86400
VIP = "192.0.2.4"
WEEK_NOTE = "alerts_7d counts the newest %s alerts of the week only; the week holds more."
RISK_NOTE = ("The risk scores are made from the newest %s alerts of the last %d days; there "
             "are more, so a score may be too low.")


def _app():
    app = FakeApp(now=lambda: NOW)
    app.store.clock = lambda: NOW - 3600
    app.services["entities"] = entity_service.create(app)
    router = Router()
    routes.register(router)
    return app, app.services["entities"], router


def _alert(app, number, address=VIP, at=None):
    """An alert of a rule of its own that names the address, created at `at`."""
    clock = app.store.clock
    if at is not None:
        app.store.clock = lambda: at
    try:
        return app.store.create("alerts", {
            "rule_id": "r%03d" % number, "rule_name": "Rule %d" % number, "title": "T",
            "status": "open", "severity": "low", "group": {"ecs.source.ip": address}})
    finally:
        app.store.clock = clock


def _watchlist(app, router, query="", principal=None):
    response = call(app, router, "GET", "/v1/entities?watched=true" + query,
                    principal=principal)
    assert response.status == 200, response.json_body()
    return response.json_body()


def _capped(what, limit):
    return {"what": what, "kind": None, "field": None, "limit": limit}


def _run(app):
    def run(text, start, end, limit, max_scan=None):
        return app.query(Principal.system(), text, start=start, end=end, limit=limit,
                         max_scan=max_scan)
    return run


def test_the_watchlist_says_when_its_alert_figures_are_of_a_part():
    app, service, router = _app()
    service.update("ip", VIP, {"watched": True})
    for number in range(7):
        _alert(app, number, at=NOW - 3600 - number)
    service.risk_alerts = 5
    answer = _watchlist(app, router)
    row = answer["items"][0]
    assert (row["value"], row["alerts_7d"], row["risk"]["partial"]) == (VIP, 5, True)
    assert answer.get("partial") is True, (
        "7 alerts of the week name the watched address, the pass read 5, the row says "
        "alerts_7d=%r, and the answer says: %r"
        % (row["alerts_7d"], {key: answer[key] for key in answer if key != "items"}))
    assert answer["capped"] == [_capped("alerts_7d", 5), _capped("risk", 5)]
    assert answer["notes"] == [WEEK_NOTE % "5", RISK_NOTE % ("5", 7)]
    assert answer["total"] == 1 and answer["next"] is None


def test_a_watchlist_made_from_every_alert_says_nothing():
    """The boundary: as many alerts as the pass reads are all of them."""
    app, service, router = _app()
    service.update("ip", VIP, {"watched": True})
    for number in range(7):
        _alert(app, number, at=NOW - 3600 - number)
    service.risk_alerts = 7
    answer = _watchlist(app, router)
    assert set(answer) == {"items", "total", "next"}
    row = answer["items"][0]
    assert (row["alerts_7d"], row["risk"]["partial"], row["risk"]["alerts"]) == (7, False, 7)
    _alert(app, 7)                                        # one more, and it is said
    answer = _watchlist(app, router)
    assert answer["partial"] is True and answer["items"][0]["alerts_7d"] == 7


def test_the_watchlist_and_the_list_say_the_same_of_the_same_pass():
    app, service, router = _app()
    service.update("ip", VIP, {"watched": True})
    for number in range(7):
        _alert(app, number, at=NOW - 3600 - number)
    service.risk_alerts = 5
    watched = _watchlist(app, router)
    listed = service.search(_run(app), sort="risk")
    assert [item["value"] for item in listed["items"]] == [VIP]
    assert listed["capped"] == watched["capped"] and listed["notes"] == watched["notes"]
    assert listed["items"][0]["risk"] == watched["items"][0]["risk"]
    assert listed["items"][0]["alerts_7d"] == watched["items"][0]["alerts_7d"] == 5
    # One kind of the watchlist is the same pass and says the same.
    assert _watchlist(app, router, "&kind=ip")["notes"] == watched["notes"]


def test_a_longer_risk_window_is_cut_without_the_week_being_cut():
    """The pass reads the week and then on into the risk window. One that stops after
    the week has counted the whole week: only the scores are said to be of a part."""
    app, service, router = _app()
    app.store.set_setting("entity_risk", {"window_days": 30})
    service.update("ip", VIP, {"watched": True})
    for number in range(2):
        _alert(app, number, at=NOW - 20 * DAY - number)
    for number in range(2, 5):
        _alert(app, number, at=NOW - 10 * DAY - number)
    for number in range(5, 7):
        _alert(app, number, at=NOW - 3600 - number)
    service.risk_alerts = 4
    answer = _watchlist(app, router)
    row = answer["items"][0]
    assert (row["alerts_7d"], row["risk"]["alerts"], row["risk"]["partial"]) == (2, 4, True)
    assert answer["partial"] is True and answer["capped"] == [_capped("risk", 4)]
    assert answer["notes"] == [RISK_NOTE % ("4", 30)]


def test_a_watchlist_that_reads_no_alert_has_nothing_to_say():
    app, service, router = _app()
    for number in range(7):
        _alert(app, number)
    service.risk_alerts = 5
    # Nothing is watched: no pass is made.
    assert _watchlist(app, router) == {"items": [], "total": 0, "next": None}
    service.update("ip", VIP, {"watched": True})
    # A caller who may not read alerts gets no alert figure, so none is of a part.
    app.store.create("roles", {"name": "notes-only",
                               "permissions": ["entities:read", "cases:read"]})
    record = app.auth.create_user("nat", roles=["notes-only"])
    reader = Principal("user", user_id=record.id, username="nat")
    answer = _watchlist(app, router, principal=reader)
    assert set(answer) == {"items", "total", "next"}
    assert (answer["items"][0]["alerts_7d"], answer["items"][0]["risk"]) == (None, None)
    # The method the route is made of answers the same, and `watchlist` its items.
    assert service.watchlist_page("ip", with_alerts=True)["partial"] is True
    assert service.watchlist("ip", with_alerts=True) == \
        service.watchlist_page("ip", with_alerts=True)["items"]
    assert "partial" not in service.watchlist_page("ip")


def test_the_number_of_alerts_one_pass_reads_is_a_setting(monkeypatch):
    assert risk.MAX_ALERTS_VARIABLE == "TRAILGREP_ENTITIES_RISK_ALERTS"
    # What the module holds is what the variable said when the program started.
    assert risk.MAX_ALERTS == risk._max_alerts()
    monkeypatch.delenv(risk.MAX_ALERTS_VARIABLE, raising=False)
    assert risk._max_alerts() == risk.DEFAULT_MAX_ALERTS == 2000
    for text, expected in (("50000", 50000), (" 100 ", 100), ("99", 100), ("0", 100),
                           ("-7", 100), ("1000000", 1000000), ("1000001", 1000000),
                           ("many", 2000), ("", 2000), ("7.5", 2000)):
        monkeypatch.setenv(risk.MAX_ALERTS_VARIABLE, text)
        assert risk._max_alerts() == expected, text
    app, service, router = _app()
    assert service.risk_alerts == risk.MAX_ALERTS
