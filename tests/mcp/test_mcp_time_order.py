"""`surrounding_events` and the span of a `run_query` result go by the instant.

An engine hands `_time` back in UTC with the fraction cut after its last digit that is
not zero: `...:05Z`, `...:05.5Z`, `...:05.51Z`. As text the whole second reads later
than every fraction of it and `.5` reads later than `.51`. An agent that asks what led
to an event and what followed it reads the lines in order, and inside one second the
order was the text's: the anchor of a whole second was shown after the events that
followed it.
"""

import pytest

from trailgrep.engine.fake import FakeEngine
from trailgrep.mcp.server import McpServer
from trailgrep.mcp.testing import Client, ScopedApp, make_app, system_request
from trailgrep.query.result import Result

SECOND = "2026-12-24T09:10:05"


def row(name, moment):
    return {"_time": moment, "_id": name, "_type": "app", "step": name}


def client_of(app):
    return Client(McpServer(app), system_request())


def ok(client, name, arguments):
    payload, failed = client.call(name, arguments)
    assert failed is False, payload
    return payload


def ids(lines):
    """The ids of event lines, in the order shown."""
    return [part[3:] for line in lines for part in line.split() if part.startswith("id=")]


def times(lines):
    return [line[3:].split(" ", 1)[0] for line in lines]


# -- what an engine hands back -------------------------------------------------------------

#: Six events of three seconds, oldest first, as they were written.
STORY = [("before", "2026-12-24T09:10:04.999Z"), ("anchor", SECOND + "Z"),
         ("half", SECOND + ".500Z"), ("half-and-a-bit", SECOND + ".510Z"),
         ("nearly-next", SECOND + ".900Z"), ("next", "2026-12-24T09:10:06Z")]


@pytest.fixture
def story():
    return client_of(make_app({"app": [row(name, moment) for name, moment in STORY]}))


def test_the_engine_spells_these_times_so_that_text_misorders_them(story):
    out = ok(story, "run_query", {"query": "_index=app", "start": "2026-12-24T09:00:00Z"})
    spelled = sorted(times("   " + line for line in out["events"]))
    assert spelled[-2:] == [SECOND + "Z", "2026-12-24T09:10:06Z"], \
        "as text the whole second comes after its own fractions"
    assert spelled.index(SECOND + ".51Z") < spelled.index(SECOND + ".5Z")


@pytest.mark.parametrize("anchor", [name for name, _ in STORY])
def test_surrounding_events_are_oldest_first_inside_one_second(story, anchor):
    out = ok(story, "surrounding_events", {"id": anchor, "index": "app",
                                           "before": "5s", "after": "5s"})
    assert ids(out["events"]) == [name for name, _ in STORY]
    marked = [line for line in out["events"] if line.startswith(">> ")]
    assert ids(marked) == [anchor]


def test_what_follows_the_anchor_is_shown_after_it(story):
    out = ok(story, "surrounding_events", {"id": "anchor", "index": "app",
                                           "before": "0s", "after": "0s"})
    shown = ids(out["events"])
    assert shown[0] == "anchor", "nothing of this second happened before its first instant"
    assert shown == ["anchor", "half", "half-and-a-bit", "nearly-next"]


def test_the_span_of_a_result_is_its_first_and_last_instant(story):
    out = ok(story, "run_query", {"query": "_index=app step!=before step!=next",
                                  "start": "2026-12-24T09:00:00Z"})
    assert out["rows_total"] == 4
    assert out["event_span"] == {"first": SECOND + "Z", "last": SECOND + ".9Z"}


def test_the_span_of_the_whole_story(story):
    out = ok(story, "run_query", {"query": "_index=app", "start": "2026-12-24T09:00:00Z"})
    assert out["event_span"] == {"first": "2026-12-24T09:10:04.999Z",
                                 "last": "2026-12-24T09:10:06Z"}


# -- every other spelling a result can carry -----------------------------------------------

class Prepared(ScopedApp):
    """An app whose searches answer with prepared events, however the query reads: a
    stage can put anything into `_time`, and so can whatever stands in for the engine."""

    def __init__(self, anchor=None, earlier=(), later=(), events=()):
        ScopedApp.__init__(self, engine=FakeEngine())
        self.anchor, self.earlier, self.later = anchor, list(earlier), list(later)
        self.found = list(events)

    def query(self, request, text, start=None, end=None, limit=100, max_scan=None,
              source="api"):
        if self.anchor is None:
            events = self.found
        elif "_id=" in text:
            events = [self.anchor]
        elif "sort _time" in text:
            events = self.later
        else:
            events = self.earlier
        result = Result(events=[dict(event) for event in events])
        result.meta["matched"] = len(events)
        return result


def around(anchor, earlier, later):
    app = Prepared(anchor=row(*anchor), earlier=[row(*item) for item in earlier],
                   later=[row(*item) for item in later])
    return ok(client_of(app), "surrounding_events", {"id": anchor[0], "before": "1h",
                                                     "after": "1h"})


def test_another_offset_is_placed_by_its_instant():
    """`+05:30` reads later than `Z` as text and here names an earlier instant."""
    out = around(("anchor", "2026-12-20T05:00:00Z"),
                 earlier=[("anchor", "2026-12-20T05:00:00Z"),
                          ("half-an-hour-before", "2026-12-20T10:00:00+05:30")],
                 later=[("anchor", "2026-12-20T05:00:00Z"),
                        ("a-minute-after", "2026-12-19T21:01:00-08:00")])
    assert ids(out["events"]) == ["half-an-hour-before", "anchor", "a-minute-after"]


def test_z_and_a_zero_offset_are_one_instant_and_keep_the_order_they_came_in():
    out = around(("anchor", "2026-12-20T05:00:00Z"),
                 earlier=[("anchor", "2026-12-20T05:00:00Z")],
                 later=[("anchor", "2026-12-20T05:00:00Z"),
                        ("same-instant", "2026-12-20T05:00:00+00:00"),
                        ("after", "2026-12-20T05:00:00.5+00:00")])
    assert ids(out["events"]) == ["anchor", "same-instant", "after"]


def test_a_number_and_a_time_without_a_zone_are_placed_by_their_instant():
    # 1797742800 is 2026-12-20T05:00:00Z.
    out = around(("anchor", "2026-12-20T05:00:00Z"),
                 earlier=[("anchor", "2026-12-20T05:00:00Z"), ("seconds", 1797742790),
                          ("no-zone", "2026-12-20T04:59:55")],
                 later=[("millis", 1797742800250), ("text-number", "1797742801"),
                        ("offset", "2026-12-20T10:30:02+05:30")])
    assert ids(out["events"]) == ["seconds", "no-zone", "anchor", "millis", "text-number",
                                  "offset"]


def test_what_is_no_time_comes_last_in_the_order_it_came_and_breaks_nothing():
    out = around(("anchor", "2026-12-20T05:00:00Z"),
                 earlier=[("anchor", "2026-12-20T05:00:00Z"), ("soon", "soon"),
                          ("before", "2026-12-20T04:59:59.5Z")],
                 later=[("nothing", None), ("after", "2026-12-20T05:00:01Z"),
                        ("a-date", "2026-12-20")])
    assert ids(out["events"]) == ["before", "anchor", "after", "soon", "nothing", "a-date"]
    assert ids(line for line in out["events"] if line.startswith(">> ")) == ["anchor"]


def span(*moments):
    app = Prepared(events=[row("e%d" % number, moment)
                           for number, moment in enumerate(moments)])
    return ok(client_of(app), "run_query", {"query": "*"}).get("event_span")


def test_the_span_goes_by_the_instant_whatever_the_spelling():
    assert span("2026-12-20T10:00:00+05:30", "2026-12-20T05:00:00Z") == \
        {"first": "2026-12-20T10:00:00+05:30", "last": "2026-12-20T05:00:00Z"}
    assert span("2026-12-20T05:00:00.5Z", "2026-12-20T05:00:00Z", "2026-12-20T05:00:00.51Z") \
        == {"first": "2026-12-20T05:00:00Z", "last": "2026-12-20T05:00:00.51Z"}
    assert span("2026-12-20T05:00:01", "2026-12-20T05:00:00Z", 1797742802) == \
        {"first": "2026-12-20T05:00:00Z", "last": "1797742802"}


def test_the_span_leaves_out_what_is_no_time():
    """`zebra` is the greatest text there is here and is no time: it was the `last`."""
    assert span("zebra", "2026-12-20T05:00:00Z", "2026-12-20T05:00:09Z", "a week ago") == \
        {"first": "2026-12-20T05:00:00Z", "last": "2026-12-20T05:00:09Z"}
    assert span("zebra", None, "") is None, "no span is claimed when nothing names an instant"


# -- first_last_seen: the earliest and latest over the source types ------------------------

PEER = "198.51.100.7"


def seen(*events):
    """`first_last_seen` of PEER over events given as (type, time)."""
    rows = [{"_time": moment, "_id": "e%d" % number, "_type": kind, "peer": PEER}
            for number, (kind, moment) in enumerate(events)]
    return ok(client_of(make_app({"app": rows})), "first_last_seen",
              {"value": PEER, "field": "peer", "start": "2026-12-24T09:00:00Z"})


def test_first_and_last_seen_are_instants_over_the_source_types():
    """One type saw it on the whole second, another half a second later and again just
    before the next second. As text the whole second is the latest of the three."""
    out = seen(("app", SECOND + "Z"), ("web", SECOND + ".5Z"), ("web", SECOND + ".9Z"))
    assert out["events"] == 3
    assert (out["first_seen"], out["last_seen"]) == (SECOND + "Z", SECOND + ".9Z")
    by_type = {row["type"]: (row["first_seen"], row["last_seen"])
               for row in out["by_source_type"]}
    assert by_type == {"app": (SECOND + "Z", SECOND + "Z"),
                       "web": (SECOND + ".5Z", SECOND + ".9Z")}


def test_first_and_last_seen_with_fractions_of_other_lengths():
    out = seen(("app", SECOND + ".51Z"), ("web", SECOND + ".5Z"), ("dns", SECOND + ".505Z"))
    assert (out["first_seen"], out["last_seen"]) == (SECOND + ".5Z", SECOND + ".51Z")


def test_first_and_last_seen_of_one_type_are_that_type_s():
    out = seen(("app", SECOND + "Z"), ("app", SECOND + ".25Z"))
    assert (out["first_seen"], out["last_seen"]) == (SECOND + "Z", SECOND + ".25Z")
