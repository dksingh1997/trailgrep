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

#: A role that reads one index: it sees the alerts made from that index and no other.
SCOPED = {"name": "cloud-reader", "indexes": ["cloudtrail"],
          "permissions": ["agents:use", "query:run", "alerts:read"]}


def alert(number, seconds_ago, **changes):
    """An alert as the product stores it: `time` and `created_at` are the same moment."""
    body = {"rule_id": "rule.%d" % (number % 7), "severity": "high", "status": "open",
            "title": "Alert %d" % number, "group": {"user": "user%d" % number},
            "count": 1, "created_at": stamp(seconds_ago), "time": stamp(seconds_ago)}
    body.update(changes)
    return body


def alerts_app(newer, older=5):
    """`older` alerts of twenty days ago behind `newer` alerts of the last day."""
    app = make_app({})
    for number in range(older):
        app.store.create("alerts", alert(number, 20 * 86400 + number))
    for number in range(newer):
        app.store.create("alerts", alert(100 + number, 60 + number))
    return app


def read_alerts(app, monkeypatch):
    """Counts the alerts the store hands out from here on: `read_alerts(...)[0]`."""
    count, whole = [0], app.store.list

    def counting(kind, *args, **kwargs):
        page = whole(kind, *args, **kwargs)
        if kind == "alerts":
            count[0] += len(page.items)
        return page

    monkeypatch.setattr(app.store, "list", counting)
    return count


TWENTY_DAYS_AGO = {"start": "-21d", "end": "-19d", "limit": 50}


def titles(payload):
    return [item["title"] for item in payload["alerts"]]


def test_a_narrower_time_range_reduces_what_list_alerts_reads(monkeypatch):
    """The range was checked alert by alert over every alert read, newest first, so five
    alerts of twenty days ago cost a read of the 400 newer ones, and lay out of reach
    behind more of them than one call reads. The store now reads the range."""
    app = alerts_app(400)
    count = read_alerts(app, monkeypatch)
    payload = ok(client_of(app), "list_alerts", TWENTY_DAYS_AGO)
    assert sorted(titles(payload)) == ["Alert %d" % n for n in range(5)]
    assert count[0] == 5, "the alerts outside the range are not read"
    assert "partial" not in payload and "next" not in payload and "note" not in payload


def test_the_range_of_list_alerts_is_decided_by_the_instant():
    """The time of an alert was compared as text. A time written with an offset names
    another instant than its digits read: one alert inside the range was left out and
    one outside was listed."""
    app = make_app({})
    end = NOW - 86400

    def local(moment, hours):
        text = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(moment + hours * 3600))
        return "%s%+03d:00" % (text, hours)

    inside, outside = local(end - 1800, 2), local(end + 1800, -2)
    app.store.create("alerts", alert(1, 0, created_at=inside, time=inside))
    app.store.create("alerts", alert(2, 0, created_at=outside, time=outside))
    app.store.create("alerts", alert(3, 86400 + 7200))
    payload = ok(client_of(app), "list_alerts", {"start": "-3d", "end": "-1d"})
    assert sorted(titles(payload)) == ["Alert 1", "Alert 3"]


def untimed(number, seconds_ago, **changes):
    """An alert that has no `time`: only the detection service writes that field, and a
    record can come from elsewhere. `created_at` is the moment it stands at."""
    body = alert(number, seconds_ago)
    del body["time"]
    body.update(changes)
    return body


def untimed_app(newer, older=5):
    """`alerts_app` with alerts that have no `time`."""
    app = make_app({})
    for number in range(older):
        app.store.create("alerts", untimed(number, 20 * 86400 + number))
    for number in range(newer):
        app.store.create("alerts", untimed(100 + number, 60 + number))
    return app


def test_alerts_without_a_time_are_not_left_out_of_a_range():
    """The store was asked for a range of `time`, and it leaves a record without the
    field out of one. Alerts that have only `created_at` were never read by a call with
    a start or an end, which then said "No alert matches these filters." They are read
    alert by alert, as before the store read the range."""
    app = untimed_app(400)
    client = client_of(app)
    found = ok(client, "list_alerts", TWENTY_DAYS_AGO)
    assert sorted(titles(found)) == ["Alert %d" % n for n in range(5)]
    assert "partial" not in found and "next" not in found and "note" not in found
    recent = ok(client, "list_alerts", {"start": "-1d", "limit": 200})
    assert recent["returned"] == 200 and recent["note"].startswith("More alerts match.")


def test_alerts_without_a_time_behind_more_than_one_call_reads_are_not_no_match(monkeypatch):
    """The same alerts behind more newer ones than one call reads: the call stopped at
    its bound, so it says that not all alerts were looked at, and `next` goes on to
    them. This is the answer the range in the store had undone."""
    monkeypatch.setattr(tools_alerts, "ALERT_SCAN", 200)
    client = client_of(untimed_app(400))
    first = ok(client, "list_alerts", TWENTY_DAYS_AGO)
    assert first["alerts"] == [] and first["partial"] is True and first["scanned"] == 200
    assert first["note"].startswith("Not all alerts were looked at: this call read the "
                                    "newest 200 ")
    assert "None of them matches; an older alert may." in first["note"]
    second = ok(client, "list_alerts", {"cursor": first["next"]})
    assert second["alerts"] == [] and second["partial"] is True
    third = ok(client, "list_alerts", {"cursor": second["next"]})
    assert sorted(titles(third)) == ["Alert %d" % n for n in range(5)]
    assert "partial" not in third and "next" not in third and "note" not in third


@pytest.mark.parametrize("time_field", [
    {}, {"time": None}, {"time": 1798000000}, {"time": ["2026-12-04T10:00:00.000Z"]},
    {"time": True}, {"time": " " + stamp(20 * 86400 + 30)},
], ids=["none", "null", "number", "list", "boolean", "text after a space"])
def test_one_alert_the_store_cannot_place_in_time_is_still_listed(time_field):
    """One alert among those the detection service wrote has no `time`, or one that is
    not a text the store can compare with the range. The store would leave it out, so
    the range is checked alert by alert and the alert is listed with the others."""
    app = alerts_app(30)
    app.store.create("alerts", untimed(7, 20 * 86400 + 30, **time_field))
    payload = ok(client_of(app), "list_alerts", TWENTY_DAYS_AGO)
    assert sorted(titles(payload)) == ["Alert %d" % n for n in (0, 1, 2, 3, 4, 7)]
    assert "partial" not in payload and "note" not in payload
    outside = ok(client_of(app), "list_alerts", {"start": "-18d", "end": "-2d"})
    assert outside == {"alerts": [], "returned": 0, "note": "No alert matches these filters."}


def test_a_time_that_is_a_text_and_no_time_is_in_no_range():
    """A `time` that is a text decides, as it does in the lists of the API: one that
    cannot be read as a time is in no range, whatever `created_at` says."""
    app = alerts_app(30)
    for number, text in ((7, "soon"), (8, "2026"), (9, "")):
        app.store.create("alerts", untimed(number, 20 * 86400 + 30, time=text))
    payload = ok(client_of(app), "list_alerts", TWENTY_DAYS_AGO)
    assert sorted(titles(payload)) == ["Alert %d" % n for n in range(5)]
    assert ok(client_of(app), "list_alerts", {"limit": 200})["returned"] == 38
    # The same where the store reads the range: a text that begins like a time.
    app = alerts_app(30)
    app.store.create("alerts", untimed(8, 20 * 86400 + 30, time="2026"))
    payload = ok(client_of(app), "list_alerts", TWENTY_DAYS_AGO)
    assert sorted(titles(payload)) == ["Alert %d" % n for n in range(5)]


def test_a_cursor_goes_on_the_way_its_call_read_the_range():
    """`next` says whether its call had the store read the range or checked it alert by
    alert, so the call that goes on reads the same list whatever was stored or deleted
    in between."""
    app = alerts_app(0, older=25)
    client = client_of(app)
    ranged = dict(TWENTY_DAYS_AGO, limit=10)
    first = ok(client, "list_alerts", ranged)
    stray = app.store.create("alerts", untimed(50, 20 * 86400 + 50)).id
    second = ok(client, "list_alerts", {"cursor": first["next"], "limit": 10})
    third = ok(client, "list_alerts", {"cursor": second["next"], "limit": 10})
    assert titles(first) + titles(second) + titles(third) \
        == ["Alert %d" % (24 - n) for n in range(25)] and "next" not in third
    # A call made now checks alert by alert, and its cursor goes on that way.
    again = ok(client, "list_alerts", ranged)
    assert titles(again)[0] == "Alert 50" and again["returned"] == 10
    app.store.delete("alerts", stray)
    rest = ok(client, "list_alerts", {"cursor": again["next"], "limit": 50})
    assert titles(again)[1:] + titles(rest) == ["Alert %d" % (24 - n) for n in range(25)]
    assert "next" not in rest


def test_list_alerts_gives_next_whenever_the_list_is_cut():
    """A list cut by `limit` said "more alerts match" and gave nothing to go on from.
    `next` carries the range of its call, so the call that goes on needs no times and a
    relative one that has moved on since changes nothing."""
    app = alerts_app(25)
    client = client_of(app)
    first = ok(client, "list_alerts", {"start": "-3d", "limit": 10})
    assert first["returned"] == 10 and first["note"].startswith("More alerts match.")
    assert "partial" not in first
    app.store.create("alerts", alert(999, 30))       # arrives between two calls
    second = ok(client, "list_alerts", {"cursor": first["next"], "limit": 10})
    third = ok(client, "list_alerts", {"cursor": second["next"], "start": "-9d", "limit": 10})
    assert (second["returned"], third["returned"]) == (10, 5) and "next" not in third
    seen = titles(first) + titles(second) + titles(third)
    assert seen == ["Alert %d" % (124 - n) for n in range(25)], "each once, newest first"
    exact = ok(client, "list_alerts", {"start": "-3d", "limit": 26})
    assert exact["returned"] == 26 and "next" not in exact and "note" not in exact


def scoped_app(hidden, seen=3):
    """`seen` alerts of an index the role above reads, behind `hidden` newer ones of
    another index."""
    app = make_app({})
    for number in range(seen):
        app.store.create("alerts", alert(number, 5000 + number,
                                         provenance={"indexes": ["cloudtrail"]}))
    for number in range(hidden):
        app.store.create("alerts", alert(100 + number, 60 + number,
                                         provenance={"indexes": ["hr"]}))
    return app


def test_list_alerts_does_not_say_no_alert_matches_when_it_stopped_looking(monkeypatch):
    """What a caller may see is decided alert by alert, and one call reads a bounded
    number. Three alerts lie behind that many the caller may not see: the answer was
    "No alert matches these filters." It says that it stopped, and `next` goes on."""
    monkeypatch.setattr(tools_alerts, "ALERT_SCAN", 200)
    app = scoped_app(hidden=400)
    client = client_of(app, agent_request(app, role=SCOPED))
    first = ok(client, "list_alerts", {"start": "-2d"})
    assert first["alerts"] == [] and first["partial"] is True and first["scanned"] == 200
    assert first["note"].startswith("Not all alerts were looked at: this call read the "
                                    "newest 200 ")
    assert "None of them matches; an older alert may." in first["note"]
    second = ok(client, "list_alerts", {"cursor": first["next"]})
    assert second["alerts"] == [] and second["partial"] is True
    assert second["note"].startswith("Not all alerts were looked at: this call read the "
                                     "next 200 ")
    third = ok(client, "list_alerts", {"cursor": second["next"]})
    assert sorted(titles(third)) == ["Alert 0", "Alert 1", "Alert 2"]
    assert "partial" not in third and "next" not in third and "note" not in third


def test_a_scan_that_reaches_the_last_alert_at_its_bound_is_whole(monkeypatch):
    monkeypatch.setattr(tools_alerts, "ALERT_SCAN", 200)
    app = scoped_app(hidden=197)
    payload = ok(client_of(app, agent_request(app, role=SCOPED)), "list_alerts")
    assert payload["returned"] == 3 and "partial" not in payload and "note" not in payload


def test_a_scan_that_stops_with_some_alerts_found_says_that_more_may_match(monkeypatch):
    monkeypatch.setattr(tools_alerts, "ALERT_SCAN", 200)
    app = scoped_app(hidden=198)
    for number in range(2):
        app.store.create("alerts", alert(900 + number, 30,
                                         provenance={"indexes": ["cloudtrail"]}))
    payload = ok(client_of(app, agent_request(app, role=SCOPED)), "list_alerts")
    assert titles(payload) == ["Alert 901", "Alert 900"] and payload["partial"] is True
    assert "Older alerts that match may be missing." in payload["note"]
    rest = ok(client_of(app, agent_request(app, roles=["cloud-reader"], username="second")),
              "list_alerts", {"cursor": payload["next"]})
    assert sorted(titles(rest)) == ["Alert 0", "Alert 1", "Alert 2"] and "next" not in rest


def test_a_list_cut_by_its_limit_and_an_empty_one_read_as_before():
    client = client_of(alerts_app(30, older=0))
    cut = ok(client, "list_alerts", {"limit": 10})
    assert cut["returned"] == 10 and cut["note"].startswith("More alerts match.")
    assert "partial" not in cut
    none = ok(client, "list_alerts", {"severity": "critical"})
    assert none == {"alerts": [], "returned": 0, "note": "No alert matches these filters."}
    assert ok(client_of(make_app({})), "list_alerts")["note"] == "No alert matches these filters."


def test_a_cursor_the_list_did_not_give_out_is_refused():
    client = client_of(alerts_app(30, older=0))
    following = ok(client, "list_alerts", {"start": "-3d", "limit": 5})["next"]
    moved = following.replace(following.split(".")[0], str(NOW - 86400), 1)
    for cursor, more in (("made-up", {}), ("-.-.made-up", {}), (following, {"status": "open"}),
                         (moved, {}), ("1.2", {})):
        payload, failed = client.call("list_alerts", dict(cursor=cursor, **more))
        assert failed and payload["code"] == "invalid_request", (cursor, payload)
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


def test_a_case_says_which_of_its_pins_are_shown_in_part():
    """The newest 20 pinned queries and the origins of the newest 10 pinned events were
    shown, and nothing said that there were more."""
    app = make_app({})
    pins = [{"id": "pin_q%d" % number, "kind": "query", "title": "Query %d" % number,
             "query": "eventName=Action%d" % number} for number in range(25)]
    pins += [{"id": "pin_e%d" % number, "kind": "event", "event": {"n": number},
              "origin": {"index": "idx", "event_id": "%016x" % number}}
             for number in range(14)]
    case_id = app.store.create("cases", {"title": "Pins", "severity": "low",
                                         "status": "open", "pins": pins}).id
    case = ok(client_of(app), "get_case", {"id": case_id})
    assert len(case["pinned_queries"]) == 20 and len(case["pinned_event_origins"]) == 10
    assert case["pinned_events"] == 14
    assert case["not_all_shown"] == ["pinned_event_origins: the newest 10 of 14",
                                     "pinned_queries: the newest 20 of 25"]
    few = app.store.create("cases", {"title": "Few", "severity": "low", "status": "open",
                                     "pins": pins[:3]}).id
    assert "not_all_shown" not in ok(client_of(app), "get_case", {"id": few})


def test_a_backtest_says_how_many_days_it_does_not_list():
    """The last 31 days that fired were listed; the earlier ones were dropped without a
    word, so the list read as every day of the range."""
    events = [{"_time": stamp(3600 + day * 86400), "_id": "%016x" % (day + 1),
               "_type": "aws:cloudtrail", "eventName": "CreateAccessKey",
               "who": "user%d" % day} for day in range(40)]
    app = make_app({"idx": events})
    app.store.create("rules", dict(RULE))
    payload = ok(client_of(app), "backtest_rule", {"rule_id": RULE["id"], "start": "-41d"})
    assert len(payload["days"]) == 31 and payload["days_not_listed"] == 9
    assert "days_not_listed" in payload["note"]
    short = backtest(backtest_with_exceptions(late_first=True, count=0))
    assert "days_not_listed" not in short and "days_not_listed" not in short["note"]


def test_notes_that_are_not_shown_are_counted():
    """A result kept three of the server's notes and a rule of a bulk backtest two."""
    from trailgrep.mcp.tools_search import _meta_flags
    notes = ["note %d" % number for number in range(5)]
    flags = _meta_flags({"matched": 1, "scanned": 1, "notes": notes})
    assert flags["notes"] == notes[:3] and flags["notes_not_shown"] == 2
    assert "notes_not_shown" not in _meta_flags({"matched": 1, "scanned": 1,
                                                 "notes": notes[:3]})
    row = {"rule_id": "r", "name": "R", "would_raise": 0, "notes": notes[:4]}
    line = _rule_line(row)
    assert line["notes"] == notes[:2] and line["notes_not_shown"] == 2
    assert "notes_not_shown" not in _rule_line(dict(row, notes=notes[:2]))


def test_a_rule_of_a_bulk_backtest_keeps_the_mark_of_a_lower_bound():
    row = {"rule_id": "r", "name": "R", "would_raise": 2, "suppressed": 7,
           "suppressed_is_lower_bound": True, "group_count": 1}
    assert _rule_line(row)["suppressed_is_lower_bound"] is True
    assert "suppressed_is_lower_bound" not in _rule_line(dict(row,
                                                              suppressed_is_lower_bound=False))
