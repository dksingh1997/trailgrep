"""A list tool never gives what it found in part of the records as all there is.

`list_alerts`, `list_cases` and `list_rules` look through stored records page by page,
up to a bound that is a setting. A call that stops at the bound says so (`partial`, a
note, and for alerts a `next` to go on from) and never answers "no alert matches".
`backtest_rule` applies every exception of a rule, as the live evaluator does. And a
list that a record shows in part (notes, linked alerts) says how much of it is shown.
"""

import time

import pytest

from trailgrep.mcp import tools_alerts, tools_rules
from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import NOW, Client, ScopedApp, agent_request, make_app, system_request
from trailgrep.mcp.tools_hunt import _rule_line

BOUND = 400


def stamp(seconds_ago):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(NOW - seconds_ago))


def ok(client, name, arguments=None):
    payload, failed = client.call(name, arguments)
    assert not failed, payload
    return payload


def client_of(app, request=None):
    return Client(McpServer(app), request or system_request())


# -------------------------------------------------------------------------- list_alerts


def alert(number, seconds_ago):
    return {"rule_id": "rule.%d" % (number % 7), "severity": "high", "status": "open",
            "title": "Alert %d" % number, "group": {"user": "user%d" % number},
            "count": 1, "created_at": stamp(seconds_ago)}


def alerts_app(newer, older=5):
    """`older` alerts of twenty days ago behind `newer` alerts of the last day."""
    app = make_app({})
    for number in range(older):
        app.store.create("alerts", alert(number, 20 * 86400 + number))
    for number in range(newer):
        app.store.create("alerts", alert(100 + number, 60 + number))
    return app


TWENTY_DAYS_AGO = {"start": "-21d", "end": "-19d", "limit": 50}


def test_list_alerts_does_not_say_no_alert_matches_when_it_stopped_looking(monkeypatch):
    """The time range is checked alert by alert over the newest alerts, and the tool
    stops after a bound. Five alerts of twenty days ago lie behind that many newer
    ones: the note "more alerts match" was written and then replaced by "No alert
    matches these filters." because the list was empty."""
    monkeypatch.setattr(tools_alerts, "ALERT_SCAN", BOUND)
    client = client_of(alerts_app(BOUND))
    payload = ok(client, "list_alerts", TWENTY_DAYS_AGO)
    assert payload["alerts"] == [] and payload["partial"] is True
    assert payload["scanned"] == BOUND
    assert payload["note"].startswith("Not all alerts were looked at: this call read the "
                                      "newest %d " % BOUND)
    assert "None of them matches; an older alert may." in payload["note"]
    assert "No alert matches" not in payload["note"]
    # ...and the call that goes on from there reaches them
    rest = ok(client, "list_alerts", dict(TWENTY_DAYS_AGO, cursor=payload["next"]))
    assert rest["returned"] == 5 and "partial" not in rest and "next" not in rest
    assert sorted(item["title"] for item in rest["alerts"]) == ["Alert %d" % n for n in range(5)]


def test_calls_that_go_on_from_next_read_every_alert_once(monkeypatch):
    """Three calls reach alerts behind two bounds. An alert stored between the calls is
    newer than where the next one goes on from, so it is neither repeated nor in the way."""
    monkeypatch.setattr(tools_alerts, "ALERT_SCAN", 200)
    app = alerts_app(400)
    client = client_of(app)
    first = ok(client, "list_alerts", TWENTY_DAYS_AGO)
    assert first["alerts"] == [] and first["scanned"] == 200
    app.store.create("alerts", alert(999, 20 * 86400))
    second = ok(client, "list_alerts", dict(TWENTY_DAYS_AGO, cursor=first["next"]))
    assert second["alerts"] == [] and second["partial"] is True and second["scanned"] == 200
    assert second["note"].startswith("Not all alerts were looked at: this call read the "
                                     "next 200 ")
    assert second["next"] != first["next"]
    third = ok(client, "list_alerts", dict(TWENTY_DAYS_AGO, cursor=second["next"]))
    assert sorted(item["title"] for item in third["alerts"]) == ["Alert %d" % n for n in range(5)]
    assert "partial" not in third and "next" not in third
    # a call from the start sees the alert that was stored in between
    again = ok(client, "list_alerts", TWENTY_DAYS_AGO)
    assert [item["title"] for item in again["alerts"]] == ["Alert 999"] and again["partial"]


def test_a_scan_that_reaches_the_last_alert_at_its_bound_is_whole(monkeypatch):
    monkeypatch.setattr(tools_alerts, "ALERT_SCAN", BOUND)
    client = client_of(alerts_app(BOUND - 5))
    payload = ok(client, "list_alerts", TWENTY_DAYS_AGO)
    assert payload["returned"] == 5 and "partial" not in payload and "note" not in payload


def test_a_scan_that_stops_with_some_alerts_found_says_that_more_may_match(monkeypatch):
    monkeypatch.setattr(tools_alerts, "ALERT_SCAN", 200)
    app = alerts_app(197, older=0)
    for number in range(6):  # three of these are among the newest 200, three behind
        app.store.create("alerts", dict(alert(900 + number, 3 * 86400), severity="low"))
    for number in range(197):
        app.store.create("alerts", alert(300 + number, 30 + number))
    payload = ok(client_of(app), "list_alerts", {"start": "-4d", "end": "-2d"})
    assert payload["returned"] == 3 and payload["partial"] is True
    assert "Older alerts that match may be missing." in payload["note"]


def test_a_list_cut_by_its_limit_and_an_empty_one_read_as_before():
    client = client_of(alerts_app(30, older=0))
    cut = ok(client, "list_alerts", {"limit": 10})
    assert cut["returned"] == 10 and cut["note"].startswith("More alerts match.")
    assert "partial" not in cut
    none = ok(client, "list_alerts", {"severity": "critical"})
    assert none == {"alerts": [], "returned": 0, "note": "No alert matches these filters."}
    assert ok(client_of(make_app({})), "list_alerts")["note"] == "No alert matches these filters."


def test_a_cursor_the_list_did_not_give_out_is_refused(monkeypatch):
    monkeypatch.setattr(tools_alerts, "ALERT_SCAN", 200)
    client = client_of(alerts_app(205, older=0))
    following = ok(client, "list_alerts", TWENTY_DAYS_AGO)["next"]
    for cursor, more in (("made-up", {}), (following, {"status": "open"})):
        payload, failed = client.call("list_alerts", dict(TWENTY_DAYS_AGO, cursor=cursor, **more))
        assert failed and payload["code"] == "invalid_request", payload
        assert "cursor" in payload["error"] and payload["hint"]


@pytest.mark.parametrize("module, reader, name, default", [
    (tools_alerts, "_alert_scan", "TRAILGREP_MCP_ALERT_SCAN", 5000),
    (tools_alerts, "_case_scan", "TRAILGREP_MCP_CASE_SCAN", 1000),
    (tools_rules, "_rule_scan", "TRAILGREP_MCP_RULE_SCAN", 20000),
])
def test_the_bounds_are_settings_with_a_checked_range(monkeypatch, module, reader, name,
                                                      default):
    read = getattr(module, reader)
    monkeypatch.delenv(name, raising=False)
    assert read() == default
    for text, wanted in (("750", 750), ("3", 200), ("99999999999", 1000000),
                         ("lots", default), ("", default), ("1e3", default)):
        monkeypatch.setenv(name, text)
        assert read() == wanted, text


# --------------------------------------------------------------------------- list_cases

LIMITED = {"name": "cloud-analyst", "indexes": ["cloudtrail"],
           "permissions": ["agents:use", "query:run", "cases:read", "alerts:read"]}
#: A pinned event of an index the role above may not read hides its case from that role.
HIDDEN_PIN = [{"id": "pin_1", "kind": "event", "event": {"salary": 100000},
               "origin": {"index": "hr", "event_id": "00000000000007d0"}}]


def cases_app(hidden, visible=3):
    app = make_app()
    for number in range(visible):
        app.store.create("cases", {"title": "Seen %d" % number, "severity": "low",
                                   "status": "open"})
    for number in range(hidden):
        app.store.create("cases", {"title": "Hidden %d" % number, "severity": "low",
                                   "status": "open", "pins": HIDDEN_PIN})
    return app


def test_list_cases_says_when_it_stopped_before_the_cases_a_caller_may_see(monkeypatch):
    """A caller with a limited data scope is shown the cases they may see whole, so more
    are read than listed. Three such cases lie behind as many hidden ones as one call
    reads: the answer was an empty list, or a note about a limit that changes nothing."""
    monkeypatch.setattr(tools_alerts, "CASE_SCAN", 200)
    app = cases_app(hidden=200)
    payload = ok(client_of(app, agent_request(app, role=LIMITED)), "list_cases")
    assert payload["cases"] == [] and payload["partial"] is True and payload["scanned"] == 200
    assert payload["note"].startswith("Not all cases were looked at: this call read the "
                                      "newest 200 ")
    assert "None of them is one you may see; an older case may be." in payload["note"]


def test_list_cases_reads_past_one_page_to_the_cases_a_caller_may_see(monkeypatch):
    monkeypatch.setattr(tools_alerts, "CASE_SCAN", 2000)
    app = cases_app(hidden=1200)
    payload = ok(client_of(app, agent_request(app, role=LIMITED)), "list_cases")
    assert sorted(item["title"] for item in payload["cases"]) == ["Seen 0", "Seen 1", "Seen 2"]
    assert "partial" not in payload and "note" not in payload


def test_list_cases_for_a_caller_who_sees_everything_reads_as_before():
    client = client_of(cases_app(hidden=4))
    whole = ok(client, "list_cases")
    assert whole["returned"] == 7 and "note" not in whole and "partial" not in whole
    cut = ok(client, "list_cases", {"limit": 5})
    assert cut["returned"] == 5 and cut["note"].startswith("More cases exist.")
    assert [item["title"] for item in cut["cases"]] == ["Hidden %d" % n for n in (3, 2, 1, 0)] \
        + ["Seen 2"]
    exact = ok(client, "list_cases", {"limit": 7})
    assert exact["returned"] == 7 and "note" not in exact
    assert ok(client_of(make_app({})), "list_cases") == {"cases": [], "returned": 0}


# --------------------------------------------------------------------------- list_rules

RULE = {"id": "test.key-created", "name": "Access key created", "severity": "high",
        "status": "active", "query": "_index=idx eventName=CreateAccessKey",
        "window": "15m", "every": "5m"}


def rules_app(count):
    app = make_app({})
    for number in range(count):
        app.store.create("rules", dict(RULE, id="test.rule-%04d" % number))
    return app


def test_list_rules_says_when_matching_is_a_lower_bound(monkeypatch):
    """The count stopped at a bound and came back as `matching`, with nothing said."""
    monkeypatch.setattr(tools_rules, "RULE_SCAN", 200)
    payload = ok(client_of(rules_app(205)), "list_rules", {"limit": 5})
    assert payload["returned"] == 5 and payload["matching"] == 200
    assert payload["matching_exact"] is False and payload["partial"] is True
    assert "`matching` is a lower bound" in payload["note"]


def test_list_rules_that_counted_every_rule_says_nothing(monkeypatch):
    monkeypatch.setattr(tools_rules, "RULE_SCAN", 200)
    payload = ok(client_of(rules_app(200)), "list_rules", {"limit": 5})
    assert payload["matching"] == 200
    for key in ("matching_exact", "partial", "note"):
        assert key not in payload


# ------------------------------------------------------------------------ backtest_rule


def backtest_with_exceptions(late_first, count=200):
    """One rule, three events of `who=late` and `count` + 1 exceptions of the rule, one
    of which leaves out `who=late`: stored first, or stored last."""
    events = [{"_time": stamp(seconds), "_id": "%016x" % (number + 1), "_type": "aws:cloudtrail",
               "eventName": "CreateAccessKey", "who": "late"}
              for number, seconds in enumerate((600, 2400, 4200))]
    app = make_app({"idx": events})
    app.store.create("rules", dict(RULE))
    filters = ["who=user%04d" % number for number in range(count)]
    filters.insert(0 if late_first else len(filters), "who=late")
    for text in filters:
        app.store.create("rule_exceptions", {"rule_id": RULE["id"], "filter": text,
                                             "reason": "expected: a known service"})
    return app


def backtest(app):
    return ok(client_of(app), "backtest_rule", {"rule_id": RULE["id"], "start": "-2h"})


def test_backtest_rule_applies_every_exception_of_the_rule():
    """The tool read one page of 200 exceptions; the live evaluator reads them all. The
    201st exception of a rule was not applied and nothing said so."""
    assert backtest(backtest_with_exceptions(late_first=True))["alerts"] == 0
    assert backtest(backtest_with_exceptions(late_first=False))["alerts"] == 0


def test_backtest_rule_applies_an_exception_behind_more_than_one_page_of_the_store():
    assert backtest(backtest_with_exceptions(late_first=False, count=1100))["alerts"] == 0


def test_backtest_rule_without_a_matching_exception_still_fires():
    app = backtest_with_exceptions(late_first=True, count=0)
    for record in app.store.list_all("rule_exceptions"):
        app.store.delete("rule_exceptions", record.id)
    assert backtest(app)["alerts"] == 3


def test_a_backtest_does_not_run_without_the_exceptions_it_could_not_read(monkeypatch):
    """A failed read of the exceptions used to be taken for "the rule has none", so the
    backtest reported alerts the live rule never raises."""
    app = backtest_with_exceptions(late_first=True, count=2)
    whole = app.store.list_all

    def failing(kind, *args, **kwargs):
        if kind == "rule_exceptions":
            raise RuntimeError("the store did not answer")
        return whole(kind, *args, **kwargs)

    monkeypatch.setattr(app.store, "list_all", failing)
    reply = client_of(app).request("tools/call", {"name": "backtest_rule", "arguments": {
        "rule_id": RULE["id"], "start": "-2h"}})
    assert "error" in reply and "result" not in reply


class LowScan(ScopedApp):
    def query(self, request, text, start=None, end=None, limit=100, max_scan=None,
              source="api"):
        return ScopedApp.query(self, request, text, start, end, limit,
                               min(int(max_scan or 200000), 50), source)


def test_a_backtest_that_read_part_of_the_events_carries_the_marks_of_it():
    """The warnings said it in words; the fields beside the counts did not."""
    from trailgrep.engine.fake import FakeEngine
    engine = FakeEngine()
    engine.add("idx", [{"_time": stamp(30 + number * 20), "_id": "%016x" % (number + 1),
                        "_type": "aws:cloudtrail", "eventName": "CreateAccessKey",
                        "who": "user%d" % number} for number in range(300)])
    app = LowScan(engine=engine)
    app.store.create("rules", dict(RULE))
    payload = backtest(app)
    assert payload["partial"] is True and payload["lower_bound"] is True
    assert any("scan limit" in text for text in payload["warnings"])


# ------------------------------------------------------------- lists shown in part


def test_an_alert_and_a_case_say_which_of_their_lists_are_shown_in_part():
    app = make_app({})
    notes = [{"id": "n%d" % number, "author": "dana", "text": "note %d" % number,
              "created_at": stamp(1000 - number)} for number in range(15)]
    alert_id = app.store.create("alerts", dict(alert(1, 60), notes=notes, entities=[
        {"kind": "user", "value": "user%d" % number} for number in range(14)])).id
    case_id = app.store.create("cases", {
        "title": "Many", "severity": "low", "status": "open", "notes": notes + notes,
        "alerts": ["alr_%d" % number for number in range(60)]}).id
    client = client_of(app)
    shown = ok(client, "get_alert", {"id": alert_id})
    assert len(shown["notes"]) == 10 and len(shown["entities"]) == 12
    assert shown["not_all_shown"] == ["entities: the first 12 of 14",
                                      "notes: the newest 10 of 15"]
    case = ok(client, "get_case", {"id": case_id})
    assert len(case["alert_ids"]) == 50 and len(case["notes"]) == 20
    assert case["not_all_shown"] == ["alert_ids: the first 50 of 60",
                                     "notes: the newest 20 of 30"]
    small = app.store.create("alerts", dict(alert(2, 60), notes=notes[:3])).id
    assert "not_all_shown" not in ok(client, "get_alert", {"id": small})


def test_a_rule_of_a_bulk_backtest_keeps_the_mark_of_a_lower_bound():
    row = {"rule_id": "r", "name": "R", "would_raise": 2, "suppressed": 7,
           "suppressed_is_lower_bound": True, "group_count": 1}
    assert _rule_line(row)["suppressed_is_lower_bound"] is True
    assert "suppressed_is_lower_bound" not in _rule_line(dict(row,
                                                              suppressed_is_lower_bound=False))
