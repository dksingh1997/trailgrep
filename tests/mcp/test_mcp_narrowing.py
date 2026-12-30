"""The oldest events of a range are found wherever they lie in it.

The engine hands events out newest first. A tool that needs the oldest events of a range
(`surrounding_events` for what followed the anchor, `first_last_seen` for the earliest
event) sorts what one read returns, and a read that the scan limit stopped sorted the
newest events only. Then the range is narrowed from its start: counts of ranges that
grow by fours show roughly where its first events are, and counts of the ranges in
between show where exactly. The counts of one call are bounded by a setting, and an
answer that could not be found within it says so.

`LowScan` is the test app with the scan limit an operator set, applied the way the
server applies it; with the stock limit the same happens above 200,000 matching events.
"""

import time

import pytest

from trailgrep.engine.fake import FakeEngine
from trailgrep.mcp import tools_partial
from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import NOW, Client, ScopedApp, agent_request, system_request

SCAN = 500
EVENTS = 3000
#: The seconds between two events of the busy time, and the age of the oldest of them.
STEP = 20
BUSY = 1 + (EVENTS - 1) * STEP
MASKED = {"name": "limited-analyst", "indexes": ["idx"],
          "permissions": ["agents:use", "query:run", "indexes:read"],
          "masked_fields": ["requestParameters.password"]}
COUNT = "| stats count() as events"


class LowScan(ScopedApp):
    """The app behind a scan limit of 500. It notes of each query whether the scan
    limit stopped it."""
    scan_limit = SCAN

    def query(self, request, text, start=None, end=None, limit=100, max_scan=None,
              source="api"):
        max_scan = min(int(max_scan or 200000), self.scan_limit)
        result = ScopedApp.query(self, request, text, start, end, limit, max_scan, source)
        self.queries[-1]["partial"] = bool((result.meta or {}).get("partial"))
        return result


def stamp(seconds_ago):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(NOW - seconds_ago))


def event(number, seconds_ago=None, address="198.51.100.7", type_name="aws:cloudtrail"):
    """Event `number` of the busy time: 0 is the newest, one every 20 seconds going
    back."""
    return {"_time": stamp(1 + number * STEP if seconds_ago is None else seconds_ago),
            "_id": "%016x" % (number + 1), "_type": type_name,
            "eventName": "Action%d" % (number % 7), "sourceIPAddress": address,
            "requestParameters": {"password": "pw-not-real-%d" % number},
            "ecs": {"source": {"ip": address}}}


def app_of(events, kind=LowScan):
    engine = FakeEngine()
    engine.add("idx", events)
    return kind(engine=engine)


def client_of(app, request=None):
    return Client(McpServer(app), request or system_request())


def ok(client, name, arguments):
    payload, failed = client.call(name, arguments)
    assert not failed, payload
    return payload


def ids(lines):
    return [part[3:] for line in lines for part in line.split() if part.startswith("id=")]


def counts(app):
    """The counts of narrower ranges that the calls so far asked for."""
    return [query for query in app.queries if query["query"].endswith(COUNT)]


def quiet_then_busy(quiet):
    """One event, `quiet` seconds of nothing, then 3,000 events up to now."""
    return [event(EVENTS, seconds_ago=BUSY + quiet)] + [event(number)
                                                        for number in range(EVENTS)]


# ------------------------------------------------------------------ surrounding_events


@pytest.mark.parametrize("quiet", [
    20000,       # the range that first counted enough held more than one read sorts
    300000,      # further from the anchor than the widest range that was counted
    5 * 86400,
])
def test_what_followed_the_anchor_is_found_after_a_quiet_time(quiet):
    """The range was widened from the anchor by fours, and the first range that held
    enough events was sorted. After 20,000 quiet seconds that range (65,536 seconds)
    held 2,277 events, more than the scan limit, and after 300,000 no range that was
    tried reached the events at all: the answer was "could not be read in order" for
    events that one read of the right range holds."""
    app = app_of(quiet_then_busy(quiet))
    anchor = event(EVENTS)
    payload = ok(client_of(app), "surrounding_events",
                 {"id": anchor["_id"], "before": "1m", "after": "7d", "limit": 4})
    assert "partial" not in payload, payload["partial"]
    assert ids(payload["events"]) == [event(number)["_id"]
                                      for number in (EVENTS, EVENTS - 1, EVENTS - 2)]
    assert payload["events"][0].startswith(">> ")
    assert payload["note"].startswith("More events exist in the window")
    assert 0 < len(counts(app)) <= 40


def test_events_right_after_the_anchor_cost_a_few_counts():
    """The usual case stays cheap: the neighbours are seconds away."""
    app = app_of([event(number) for number in range(EVENTS)])
    anchor = event(2899)
    payload = ok(client_of(app), "surrounding_events",
                 {"id": anchor["_id"], "before": "1m", "after": "7d", "limit": 4})
    shown = ids(payload["events"])
    at = shown.index(anchor["_id"])
    assert shown[at:at + 3] == [event(number)["_id"] for number in (2899, 2898, 2897)]
    assert "partial" not in payload
    assert 0 < len(counts(app)) <= 8


def test_the_counts_of_one_call_are_bounded_and_the_answer_says_so(monkeypatch):
    monkeypatch.setattr(tools_partial, "NARROW_QUERIES", 6)
    app = app_of(quiet_then_busy(300000))
    anchor = event(EVENTS)
    payload = ok(client_of(app), "surrounding_events",
                 {"id": anchor["_id"], "before": "1m", "after": "7d", "limit": 4})
    assert len(counts(app)) == 6
    assert ids(payload["events"]) == [anchor["_id"]]
    assert "could not be read in order" in payload["partial"]
    assert "not the oldest of all" in payload["partial"]
    assert "6 narrower ranges" in payload["partial"]


def test_no_range_is_counted_when_the_setting_is_zero(monkeypatch):
    monkeypatch.setattr(tools_partial, "NARROW_QUERIES", 0)
    app = app_of(quiet_then_busy(20000))
    payload = ok(client_of(app), "surrounding_events",
                 {"id": event(EVENTS)["_id"], "before": "1m", "after": "7d", "limit": 4})
    assert counts(app) == []
    assert "could not be read in order" in payload["partial"]


def test_one_second_with_more_events_than_a_read_sorts_is_said():
    """Narrowing ends at one second. When that second alone holds more events than one
    read may sort, no narrower range exists, and the answer names the second."""
    crowd = [dict(event(number, seconds_ago=3600), _id="c%05d" % number)
             for number in range(SCAN + 100)]
    app = app_of([event(EVENTS, seconds_ago=7200)] + crowd)
    payload = ok(client_of(app), "surrounding_events",
                 {"id": event(EVENTS)["_id"], "before": "1m", "after": "1d", "limit": 4})
    assert ids(payload["events"]) == [event(EVENTS)["_id"]]
    assert "could not be read in order" in payload["partial"]
    assert "not the oldest of all" in payload["partial"]
    assert "Narrowing the range does not help" in payload["partial"]
    assert stamp(3600)[:19] in payload["partial"]


# --------------------------------------------------------------------- first_last_seen


def test_the_earliest_event_is_found_when_the_count_itself_stopped_early():
    """Under a masked field the server counts the events it reads itself, and the scan
    limit stops it: the first time it gave was that of the newest events read, and no
    event could be shown as the earliest. The range is narrowed until a count is whole,
    and the earliest event of the whole range is read from there."""
    app = app_of([event(number) for number in range(EVENTS)])
    client = client_of(app, agent_request(app, role=MASKED))
    payload = ok(client, "first_last_seen", {"value": "198.51.100.7", "start": "-30d"})
    earliest = event(EVENTS - 1)
    assert payload["events"] == SCAN and payload["events_exact"] is False
    assert "lower bound" in payload["partial"] and "scan limit" in payload["partial"]
    assert "id=%s " % earliest["_id"] in payload["first_event"]
    assert payload["first_seen"][:19] == earliest["_time"][:19]
    assert "first_seen and first_event are of the whole range" in payload["partial"]
    assert "first_event_unknown" not in payload
    assert "id=%s " % event(0)["_id"] in payload["last_event"]
    assert len(counts(app)) <= 40


def test_a_count_that_stopped_early_and_found_nothing_leads_to_a_narrower_range():
    """The 40 oldest events and the 10 newest are of a source type the server knows, so
    it still finds the address in them after masking; in the 2,950 between them it does
    not. A count of a range that ends among those reads its newest 500 events, finds
    none and stops: that says nothing about the older events of the range. It leads to
    a narrower range, not to giving up."""
    def kind(number):
        return "aws:cloudtrail" if number < 10 or number >= EVENTS - 40 else "t00"
    app = app_of([event(number, type_name=kind(number)) for number in range(EVENTS)])
    client = client_of(app, agent_request(app, role=MASKED))
    payload = ok(client, "first_last_seen", {"value": "198.51.100.7", "start": "-30d"})
    earliest = event(EVENTS - 1)
    assert payload["events"] == 10 and payload["events_exact"] is False
    assert "id=%s " % earliest["_id"] in payload["first_event"]
    assert payload["first_seen"][:19] == earliest["_time"][:19]
    assert "first_event_unknown" not in payload
    assert [query for query in counts(app) if query["partial"]], \
        "no count of this call stopped early: the test shows nothing"


def test_an_earliest_event_that_cannot_be_read_is_not_shown():
    """Six hundred events share the first second: no read under the scan limit sorts
    them, and no event is passed off as the earliest."""
    crowd = [dict(event(number, seconds_ago=7200), _id="c%05d" % number)
             for number in range(SCAN + 100)]
    app = app_of(crowd + [event(number) for number in range(50)])
    payload = ok(client_of(app), "first_last_seen", {"value": "198.51.100.7",
                                                     "start": "-30d"})
    assert payload["events"] == SCAN + 150 and "partial" not in payload
    assert payload["first_seen"][:19] == stamp(7200)[:19]
    assert "first_event" not in payload
    assert "not the oldest of all" in payload["first_event_unknown"]
    assert "The range cannot be narrowed further" in payload["first_event_unknown"]
    assert stamp(7200)[:19] in payload["first_event_unknown"]


def test_a_lower_bound_whose_earliest_event_cannot_be_read_says_both():
    """The count stopped early and the first second holds more events than one read may
    sort: the first time stays that of the newest events read, and is called that."""
    crowd = [dict(event(number, seconds_ago=7200), _id="c%05d" % number)
             for number in range(SCAN + 100)]
    app = app_of(crowd + [event(number) for number in range(50)])
    client = client_of(app, agent_request(app, role=MASKED))
    payload = ok(client, "first_last_seen", {"value": "198.51.100.7", "start": "-30d"})
    assert payload["events"] == SCAN and payload["events_exact"] is False
    assert "first_seen is the first time among the newest events read" in payload["partial"]
    assert "first_event" not in payload
    assert "not the oldest of all" in payload["first_event_unknown"]
    assert "none matches before %s" % stamp(7200)[:19] in payload["first_event_unknown"]


# ----------------------------------------------------------------------------- setting


def test_the_bound_on_counts_is_a_setting_with_a_checked_range(monkeypatch):
    name = tools_partial.NARROW_QUERIES_VARIABLE
    assert name == "TRAILGREP_MCP_NARROW_QUERIES"
    monkeypatch.delenv(name, raising=False)
    assert tools_partial._narrow_queries() == 64
    for text, wanted in (("12", 12), ("0", 0), ("-3", 0), ("100000", 500), ("many", 64),
                         ("", 64), (" 30 ", 30)):
        monkeypatch.setenv(name, text)
        assert tools_partial._narrow_queries() == wanted, text
