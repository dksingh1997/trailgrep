"""`GET /v1/query/context`: the events shown after the event are the ones that follow it.

The side after the event is read oldest first, by sorting what a read returns. When the
window after the event holds more events than one query may read, the read stops at the
scan limit and the sort sees the newest part of the window only: the "next" events came
from the far end of the window, and nothing said that the ones in between were missing.

The scan limit: the server gives a query that names none its own (`query_max_scan`,
200,000 as shipped). The app of these tests does the same with 500, so that a test needs
2,000 events. One event a second; event 0 is the newest.
"""

import json

from queryapi_testlib import NOW, body_text, stamp

from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call

SCAN = 500


class App(FakeApp):
    """`FakeApp` with the one thing the server's `query` adds that matters here: a query
    that names no scan limit gets the server's. `reads` counts the queries."""

    reads = 0

    def query(self, request, text, start=None, end=None, limit=100, max_scan=None,
              source="api", after=None):
        self.reads += 1
        if max_scan is None:
            max_scan = SCAN
        return FakeApp.query(self, request, text, start, end, limit=limit, max_scan=max_scan,
                             source=source, after=after)


def event(number, moment, **more):
    return dict({"_time": stamp(moment), "_id": "e-%05d" % number, "_type": "t", "n": number},
                **more)


def setup(events=None):
    from trailgrep.api.routes import query
    app = App(now=lambda: float(NOW))
    if events is None:
        # Event n happened n seconds before the newest; every tenth is of host `b`.
        events = [event(number, NOW - 1 - number, host="b" if number % 10 == 0 else "a")
                  for number in range(2000)]
    app.engine.add("idx", events)
    router = Router()
    query.register(router)
    return app, router


def context(app, router, event_id, after, more=""):
    answer = call(app, router, "GET", "/v1/query/context?index=idx&event_id=%s&before=10s"
                                      "&after=%s&limit=5%s" % (event_id, after, more))
    assert answer.status == 200, body_text(answer)
    return json.loads(body_text(answer))


def newer(found):
    ids = [item["_id"] for item in found["events"]]
    at = found["position"]
    assert ids[at] == found["anchor_id"]
    assert found["newer"] == at
    return ids[:at]


NEXT_FIVE = ["e-01495", "e-01496", "e-01497", "e-01498", "e-01499"]


def test_a_window_after_the_event_that_one_query_can_read_shows_the_next_events():
    """400 events follow the event in the window, fewer than the scan limit: one read."""
    app, router = setup()
    found = context(app, router, "e-01500", "400s")
    assert newer(found) == NEXT_FIVE
    assert found["truncated"] is True and "after_problem" not in found
    assert app.reads == 3


def test_the_events_shown_after_the_event_are_the_ones_that_follow_it():
    """1,500 events follow the event in the hour after it and one query reads 500."""
    app, router = setup()
    found = context(app, router, "e-01500", "1h")
    assert newer(found) == NEXT_FIVE, found["truncated"]
    assert found["truncated"] is True and "after_problem" not in found
    assert found["older"] == 4       # the newest five up to the event hold the event


def test_a_window_of_exactly_as_many_events_as_one_query_reads_is_read_once():
    """The limit itself: 500 events follow the event, and 500 may be read."""
    app, router = setup()
    found = context(app, router, "e-01500", "500s")
    assert newer(found) == NEXT_FIVE and app.reads == 3
    found = context(app, router, "e-01500", "501s")   # one more: read in narrower ranges
    assert newer(found) == NEXT_FIVE and "after_problem" not in found


def test_a_chosen_field_keeps_to_the_related_events_that_follow():
    """Host `b` has every tenth event: 150 follow in the hour, one read holds them. Host
    `a` has 1,350: its next five are still the next five of that host."""
    app, router = setup()
    found = context(app, router, "e-01500", "1h", "&fields=host")
    assert newer(found) == ["e-01450", "e-01460", "e-01470", "e-01480", "e-01490"]
    found = context(app, router, "e-01501", "1h", "&fields=host")
    assert newer(found) == ["e-01495", "e-01496", "e-01497", "e-01498", "e-01499"]
    assert found["truncated"] is True and found["values"] == {"host": ["a"]}


def test_the_last_events_before_a_flood_are_shown_and_nothing_from_beyond_it():
    """Three events follow the event, then 600 arrive in one second, more than one
    query reads: the three are the events after it, and none from further on is."""
    anchor = NOW - 2000
    events = [event(0, anchor)] + [event(number, anchor + number) for number in (1, 2, 3)]
    events += [event(100 + number, anchor + 5) for number in range(600)]
    events += [event(900 + number, anchor + 10 + number) for number in range(50)]
    app, router = setup(events)
    found = context(app, router, "e-00000", "1h")
    assert newer(found) == ["e-00003", "e-00002", "e-00001"]
    assert found["truncated"] is True and "after_problem" not in found


def test_a_flood_right_after_the_event_is_said_and_no_event_is_shown_as_the_next():
    """600 events in the second after the event cannot be read in order: none is shown
    after the event, and the answer says why."""
    anchor = NOW - 2000
    events = [event(0, anchor), event(1, anchor - 1)]
    events += [event(100 + number, anchor + 1) for number in range(600)]
    events += [event(900 + number, anchor + 10 + number) for number in range(50)]
    app, router = setup(events)
    found = context(app, router, "e-00000", "1h")
    assert newer(found) == [] and found["newer"] == 0
    assert found["truncated"] is True
    assert "could not be read in order" in found["after_problem"]
    assert "one second" in found["after_problem"]
    assert [item["_id"] for item in found["events"]] == ["e-00000", "e-00001"]


def test_an_event_with_nothing_after_it_has_no_problem():
    app, router = setup()
    found = context(app, router, "e-00000", "1h")
    assert newer(found) == [] and "after_problem" not in found
    assert found["older"] == 4 and found["truncated"] is True   # ten seconds before it


def test_events_that_share_a_second_after_the_event_are_all_among_the_next():
    """Ties: three events in the second after the event and three in the one after
    that, then 1,500 more. The next five are the three of the first second and two of
    the second one, nearest first from the event, and none from further on."""
    anchor = NOW - 3000
    events = [event(0, anchor), event(1, anchor), event(2, anchor - 1)]
    events += [event(10 + number, anchor + 1) for number in range(3)]
    events += [event(20 + number, anchor + 2) for number in range(3)]
    events += [event(100 + number, anchor + 3 + number) for number in range(1500)]
    app, router = setup(events)
    found = context(app, router, "e-00000", "1h")
    # (`e-00001` shares the second of the event itself: it is read with the side before.)
    shown = [name for name in newer(found) if name != "e-00001"]
    assert len(shown) == 5 and found["truncated"] is True and "after_problem" not in found
    assert set(shown[2:]) == set(["e-00010", "e-00011", "e-00012"])     # the nearest second
    assert set(shown[:2]) < set(["e-00020", "e-00021", "e-00022"])
    # The event that shares the second of the event, and the one before it, are there.
    assert set(["e-00001", "e-00002"]) <= set(item["_id"] for item in found["events"])
    # With room for all six, both seconds are whole and the first of the rest follows.
    answer = call(app, router, "GET", "/v1/query/context?index=idx&event_id=e-00000"
                                      "&before=10s&after=1h&limit=7")
    wider = json.loads(body_text(answer))
    ids = [item["_id"] for item in wider["events"]]
    assert ids[0] == "e-00100" and sorted(ids[1:4]) == ["e-00020", "e-00021", "e-00022"]
    assert sorted(ids[4:7]) == ["e-00010", "e-00011", "e-00012"]
