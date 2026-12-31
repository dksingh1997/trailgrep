"""Live tail by cursor polling: `GET` and `POST /v1/query/tail`.

The fake engine makes an event searchable the moment it is added, so "committed late"
is modelled by adding an event whose `_ingest_time` is older than events the tail has
already returned."""

import importlib
import itertools
import random
from types import SimpleNamespace
from urllib.parse import quote

import pytest
from queryapi_testlib import NOW, Clock, data, stamp

from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.engine import QuickwitEngine, engine_index_id
from trailgrep.engine.fake import FakeEngine
from trailgrep.queryapi import service
from trailgrep.queryapi import tail as live

URL = "/v1/query/tail"
KEYS = ["items", "lag_ms", "meta", "more", "next", "poll_after_ms", "reset", "settle_ms",
        "skipped"]


def event(number, ingested, happened=None, user="alice", **more):
    """Event `number`, ingested at `ingested` (epoch seconds, fractions kept)."""
    whole = int(ingested)
    made = {"_time": stamp(happened if happened is not None else whole - 1),
            "_id": "e-%05d" % number, "_type": "okta:system",
            "_ingest_time": "%s.%03dZ" % (stamp(whole)[:-1], int(round((ingested - whole) * 1000))),
            "user": {"name": user}, "sourceIPAddress": "198.51.100.%d" % (number % 200 + 1),
            "n": number}
    made.update(more)
    return made


@pytest.fixture
def app(clock):
    made = FakeApp(now=clock)
    made.engine.create_index("live")
    yield made
    found = made.services.get("queryapi")
    if found is not None:
        found.stop()


@pytest.fixture
def tail(app):
    return service.get(app).tail


@pytest.fixture
def get(api):
    """`get(after=..., query=..., index="live")` -> the JSON body; asserts 200."""
    def send(expect=200, principal=None, **params):
        params.setdefault("index", "live")
        url = URL + "?" + "&".join("%s=%s" % (name, quote(str(value), safe=""))
                                   for name, value in params.items() if value is not None)
        response = api("GET", url, principal=principal)
        assert response.status == expect, data(response)
        return data(response)
    return send


def ids(answer):
    return [item["_id"] for item in answer["items"]]


def follow(get, clock, cursor, polls=1, step=2, **params):
    """Poll `polls` times, `step` seconds apart. Returns `(ids in order, cursor)`."""
    seen = []
    for _ in range(polls):
        clock.advance(step)
        answer = get(after=cursor, **params)
        seen.extend(ids(answer))
        cursor = answer["next"]
    return seen, cursor


# --------------------------------------------------------------------------- the first call


def test_the_first_call_returns_the_newest_events_oldest_first_and_a_cursor(app, get, monkeypatch):
    # Exercise timing propagation without assuming a sub-millisecond host.
    timer = SimpleNamespace(monotonic=itertools.count(0, 0.007).__next__)
    monkeypatch.setattr(importlib.import_module("trailgrep.query.execute"), "time", timer)
    app.engine.add("live", [event(n, NOW - 30 + n) for n in range(10)])
    first = get(limit=4)
    assert sorted(first) == KEYS
    assert ids(first) == ["e-00006", "e-00007", "e-00008", "e-00009"]
    assert first["more"] is False and first["poll_after_ms"] == 2000
    assert first["skipped"] == 0 and first["reset"] is False
    assert first["settle_ms"] == 40000                 # 3 x commit timeout 10 s + 10 s
    assert first["lag_ms"] == 21000                    # the newest was ingested 21 s ago
    assert first["meta"] == {"exact": True, "partial": False, "engine_queries": 1,
                             "engine_ms": 7, "indexes": ["live"], "notes": []}
    assert isinstance(first["next"], str) and first["next"]
    # Nothing new: an empty answer and a cursor to go on with.
    again = get(after=first["next"])
    assert again["items"] == [] and again["lag_ms"] is None and again["more"] is False


def test_the_default_is_fifty_and_the_most_is_five_hundred(app, get):
    app.engine.add("live", [event(n, NOW - 50 + n * 0.05) for n in range(700)])
    assert len(get()["items"]) == 50
    assert len(get(limit=500)["items"]) == 500
    assert len(get(limit=9999)["items"]) == 500
    assert get(expect=400, limit=0)["error"]["field"] == "limit"
    assert get(expect=400, limit="many")["error"]["field"] == "limit"


def test_a_quiet_index_starts_with_its_newest_events_however_old(app, get):
    # Nothing was ingested in the last minute: the first call fills up with the newest
    # by event time, with a second request.
    app.engine.add("live", [event(n, NOW - 86400 + n) for n in range(5)])
    first = get(limit=3)
    assert ids(first) == ["e-00002", "e-00003", "e-00004"]
    assert first["meta"]["engine_queries"] == 2
    assert get(after=first["next"])["items"] == []


def test_an_empty_index_gives_a_cursor_to_wait_with(app, get, clock):
    first = get()
    assert first["items"] == [] and first["lag_ms"] is None
    app.engine.add("live", [event(1, NOW + 1)])
    clock.advance(2)
    assert ids(get(after=first["next"])) == ["e-00001"]


# --------------------------------------------------------------------------- order, once only


def test_events_come_in_ingest_order_whatever_their_own_time(app, get, clock):
    first = get()
    app.engine.add("live", [
        event(1, NOW + 1.5, happened=NOW + 1),
        event(2, NOW + 0.2, happened=NOW - 30 * 86400),      # back-dated a month
        event(3, NOW + 1.0, happened=NOW + 500),             # a clock that runs ahead
        event(4, NOW + 0.2, happened=NOW)])                  # same instant as 2: `_id` decides
    clock.advance(2)
    answer = get(after=first["next"])
    assert ids(answer) == ["e-00002", "e-00004", "e-00003", "e-00001"]
    assert answer["lag_ms"] == 500                    # 12:00:02 minus 12:00:01.5
    assert get(after=answer["next"])["items"] == []


def test_every_event_is_returned_exactly_once(app, get, clock):
    rng = random.Random(7)
    cursor = get()["next"]
    added, returned = [], []
    number = 0
    for _ in range(60):
        clock.advance(rng.choice([0.5, 1, 2, 3]))
        batch = []
        for _ in range(rng.randint(0, 6)):
            number += 1
            # Stamped up to eight seconds ago: commits arrive out of ingest order.
            batch.append(event(number, clock.now - rng.uniform(0, 8)))
        app.engine.add("live", batch)
        added.extend(item["_id"] for item in batch)
        answer = get(after=cursor, limit=rng.choice([3, 50]))
        returned.extend(ids(answer))
        cursor = answer["next"]
    while True:
        clock.advance(1)
        answer = get(after=cursor)
        returned.extend(ids(answer))
        cursor = answer["next"]
        if not answer["more"] and not answer["items"]:
            break
    assert len(returned) == len(set(returned))
    assert sorted(returned) == sorted(added)


def test_an_event_committed_late_is_still_returned_once(app, get, clock):
    cursor = get()["next"]
    app.engine.add("live", [event(1, NOW + 1), event(3, NOW + 3)])
    clock.advance(4)
    answer = get(after=cursor)
    assert ids(answer) == ["e-00001", "e-00003"]
    # Stamped before event 3, searchable after it: another index committed later.
    app.engine.add("live", [event(2, NOW + 2)])
    seen, cursor = follow(get, clock, answer["next"], polls=3)
    assert seen == ["e-00002"]
    # A minute on the look-back window (40 s) is over for all three.
    seen, cursor = follow(get, clock, cursor, polls=30)
    assert seen == []


def test_a_commit_slower_than_its_timeout_loses_nothing(app, get, clock):
    # Measured on the real engine: commit timeout 5 s, searchable 9 s after ingest.
    app.engine.set_commit_timeout("live", 5)
    first = get()
    assert first["settle_ms"] == 30000
    cursor, returned = first["next"], []
    batches = [[event(10 * batch + n, NOW + 1 + 3 * batch + n * 0.1) for n in range(5)]
               for batch in range(6)]
    for second in range(1, 60):
        clock.advance(1)
        for batch, events in enumerate(batches):
            if second == 1 + 3 * batch + 9:                # nine seconds after its stamp
                app.engine.add("live", events)
        answer = get(after=cursor)
        assert answer["meta"]["exact"] is True and answer["skipped"] == 0, answer["meta"]
        assert answer["meta"]["engine_queries"] == 1
        if answer["items"]:                                # shown by the first call after
            assert answer["lag_ms"] <= 9000
        returned.extend(ids(answer))
        cursor = answer["next"]
    wanted = [item["_id"] for events in batches for item in events]
    assert returned == wanted                              # exactly once, in ingest order


def test_a_batch_later_than_the_look_back_window_is_counted_not_claimed(app, get, clock):
    app.engine.set_commit_timeout("live", 5)                   # look-back 30 s, guard 60 s
    cursor = get()["next"]
    app.engine.add("live", [event(1, NOW + 1)])
    seen, cursor = follow(get, clock, cursor, polls=20)        # 40 seconds
    assert seen == ["e-00001"]
    app.engine.add("live", [event(n, NOW + 2) for n in (2, 3, 4)])     # 38 s after their stamp
    clock.advance(2)
    answer = get(after=cursor)
    assert answer["items"] == [] and answer["skipped"] == 3
    assert answer["meta"]["exact"] is False and answer["meta"]["partial"] is True
    assert "3 events became searchable more than 30 seconds after" in answer["meta"]["notes"][0]
    # Said once: the tail goes on, exact again, and never shows them.
    app.engine.add("live", [event(9, clock.now - 1)])
    clock.advance(2)
    after = get(after=answer["next"])
    assert ids(after) == ["e-00009"] and after["skipped"] == 0
    assert after["meta"]["exact"] is True and after["meta"]["notes"] == []
    seen, cursor = follow(get, clock, after["next"], polls=40)
    assert seen == []
    count = data(call(app, _router(), "POST", "/v1/query",
                      {"query": "_index=live | stats count() as n", "start": "all"}))
    assert count["rows"] == [[5]]                              # a search finds them


def test_a_late_batch_is_counted_while_others_are_shown(app, get, clock):
    app.engine.set_commit_timeout("live", 5)
    cursor = get()["next"]
    app.engine.add("live", [event(1, NOW + 1)])
    seen, cursor = follow(get, clock, cursor, polls=25)        # 50 seconds
    clock.advance(2)
    app.engine.add("live", [event(2, NOW + 3), event(3, clock.now - 9), event(4, clock.now)])
    answer = get(after=cursor)
    assert ids(answer) == ["e-00003", "e-00004"] and answer["skipped"] == 1
    assert answer["meta"]["exact"] is False


def test_the_limit_of_what_a_tail_notices_is_the_guard_stretch(app, get, clock):
    # Later than the look-back window and the guard stretch together (30 s + 60 s): the
    # tail reads nothing that far back, so it cannot say. The docs page states this limit.
    app.engine.set_commit_timeout("live", 5)
    cursor = get()["next"]
    seen, cursor = follow(get, clock, cursor, polls=60)        # two minutes
    app.engine.add("live", [event(1, NOW + 1)])
    clock.advance(2)
    answer = get(after=cursor)
    assert answer["items"] == [] and answer["skipped"] == 0 and answer["meta"]["exact"] is True


def test_a_tail_too_busy_to_count_late_events_does_not_claim_exact(app, get, clock, tail):
    tail.fetch = 50
    app.engine.set_commit_timeout("live", 5)
    cursor = get()["next"]
    # One event a second: ninety seconds of them are more than one read holds, the
    # look-back window alone is not.
    returned = []
    for second in range(1, 120):
        clock.advance(1)
        app.engine.add("live", [event(second, clock.now - 0.5)])
        answer = get(after=cursor)
        returned.extend(ids(answer))
        cursor = answer["next"]
    assert returned == ["e-%05d" % n for n in range(1, 120)]   # still exactly once
    assert answer["meta"]["exact"] is False and answer["skipped"] == 0
    assert answer["meta"]["engine_queries"] == 2
    assert "cannot tell whether an event became searchable late" in answer["meta"]["notes"][0]
    # Quiet again: the stretch empties, then one call has no count to compare with (the
    # calls before could not make one), and from then on the tail is exact.
    notes = []
    for _ in range(40):
        clock.advance(2)
        quiet = get(after=cursor)
        cursor = quiet["next"]
        assert quiet["items"] == [] and quiet["meta"]["exact"] is False
        notes = quiet["meta"]["notes"]
        if quiet["meta"]["engine_queries"] == 1:
            break
    assert "from this call on" in notes[0]
    clock.advance(2)
    assert get(after=cursor)["meta"]["exact"] is True


def test_the_cursor_stays_small_once_events_have_settled(app, get, clock):
    cursor = get()["next"]
    app.engine.add("live", [event(n, NOW + 1) for n in range(40)])
    clock.advance(2)
    busy = get(after=cursor)
    assert len(busy["items"]) == 40 and len(busy["next"]) > 250      # forty hashes
    seen, cursor = follow(get, clock, busy["next"], polls=25)
    assert seen == [] and len(cursor) < 46


def _router():
    from trailgrep.api.routes import query
    made = Router()
    query.register(made)
    return made


# --------------------------------------------------------------------------- more than fit


def test_more_than_the_limit_is_handed_out_oldest_first_over_several_calls(app, get, clock):
    cursor = get()["next"]
    app.engine.add("live", [event(n, NOW + 1 + n * 0.01) for n in range(120)])
    clock.advance(3)
    one = get(after=cursor, limit=50)
    assert ids(one) == ["e-%05d" % n for n in range(50)]
    assert one["more"] is True and one["poll_after_ms"] == 250
    two = get(after=one["next"], limit=50)
    assert ids(two) == ["e-%05d" % n for n in range(50, 100)] and two["more"] is True
    three = get(after=two["next"], limit=50)
    assert ids(three) == ["e-%05d" % n for n in range(100, 120)]
    assert three["more"] is False and three["poll_after_ms"] == 2000
    assert get(after=three["next"])["items"] == []


def test_after_latest_starts_again_at_the_newest(app, get, clock):
    cursor = get()["next"]
    app.engine.add("live", [event(n, NOW + 1 + n * 0.01) for n in range(300)])
    clock.advance(3)
    behind = get(after=cursor, limit=10)
    assert behind["more"] is True
    jumped = get(after="latest", limit=5)
    assert ids(jumped) == ["e-%05d" % n for n in range(295, 300)] and jumped["more"] is False
    app.engine.add("live", [event(900, NOW + 3.5)])
    clock.advance(1)
    assert ids(get(after=jumped["next"])) == ["e-00900"]       # none of the 290 passed over


def test_a_window_fuller_than_one_read_returns_nothing_twice(app, get, clock, tail):
    # Two events a second: the look-back window (30 s) holds more than one read (51), so
    # the tail takes shorter stretches; what it remembers beyond a stretch stays.
    tail.fetch = 50
    app.engine.set_commit_timeout("live", 5)
    cursor = get()["next"]
    returned = []
    for second in range(1, 100):
        clock.advance(1)
        app.engine.add("live", [event(2 * second, clock.now - 0.5),
                                event(2 * second + 1, clock.now - 0.2)])
        answer = get(after=cursor)
        returned.extend(ids(answer))
        cursor = answer["next"]
    assert returned == ["e-%05d" % n for n in range(2, 200)]


def test_a_tail_that_is_far_behind_reads_shorter_stretches(app, get, clock, tail):
    tail.fetch = 40                       # one read holds forty events
    cursor = get()["next"]
    # 150 events over fifteen seconds: more than one read, never more than 40 a second.
    app.engine.add("live", [event(n, NOW + 1 + n * 0.1) for n in range(150)])
    clock.advance(17)
    returned, queries = [], []
    for _ in range(40):
        answer = get(after=cursor, limit=25)
        returned.extend(ids(answer))
        queries.append(answer["meta"]["engine_queries"])
        cursor = answer["next"]
        assert answer["skipped"] == 0 and answer["meta"]["partial"] is False
        if not answer["more"]:
            break
        clock.advance(0.25)
    assert returned == ["e-%05d" % n for n in range(150)]
    # One read with the guard stretch, one without, then the shorter stretches.
    assert max(queries) <= 4 and queries[-1] == 2
    clock.advance(120)
    cursor = get(after=cursor)["next"]
    clock.advance(2)
    assert get(after=cursor)["meta"]["engine_queries"] == 1    # quiet again: one search


def test_a_stream_too_busy_to_wait_for_late_commits_says_so(app, get, clock, tail):
    tail.fetch = 30
    cursor = get()["next"]
    # Twenty events a second for nine seconds, read right after: all of it inside the
    # settle interval, and more than one read holds.
    app.engine.add("live", [event(n, NOW + 1 + n / 20.0) for n in range(180)])
    clock.advance(11)
    returned, notes = [], []
    for _ in range(80):
        answer = get(after=cursor, limit=30)
        returned.extend(ids(answer))
        notes.extend(answer["meta"]["notes"])
        cursor = answer["next"]
        if not answer["more"]:
            break
        clock.advance(0.25)
    assert returned == ["e-%05d" % n for n in range(180)]
    assert any("moved on early" in note for note in notes)


def test_one_second_with_more_events_than_a_read_holds_is_cut_and_said_so(app, get, clock,
                                                                         tail):
    tail.fetch = 20
    cursor = get()["next"]
    app.engine.add("live", [event(n, NOW + 1) for n in range(60)]       # one object, one stamp
                   + [event(100 + n, NOW + 3) for n in range(3)])
    clock.advance(20)
    # The tail walks up to the busy second in stretches that hold nothing.
    cut = get(after=cursor, limit=10)
    for _ in range(8):
        if cut["items"]:
            break
        assert cut["more"] is True and cut["skipped"] == 0
        cut = get(after=cut["next"], limit=10)
    assert len(cut["items"]) == 10 and cut["skipped"] == 50
    assert cut["more"] is True
    assert cut["meta"]["partial"] is True and cut["meta"]["exact"] is False
    assert "left out" in cut["meta"]["notes"][-1]
    # The tail goes on with the next second and loses nothing else.
    seen, cursor = follow(get, clock, cut["next"], polls=4, step=0.5)
    assert seen == ["e-00100", "e-00101", "e-00102"]


def test_a_busy_tail_moves_on_early_and_says_so(app, get, clock, tail):
    tail.max_seen = 5
    cursor = get()["next"]
    app.engine.add("live", [event(n, NOW + 1 + n * 0.1) for n in range(12)])
    clock.advance(3)
    answer = get(after=cursor)
    assert len(answer["items"]) == 12
    assert "moved on early" in answer["meta"]["notes"][0]
    assert answer["meta"]["partial"] is False and answer["skipped"] == 0
    seen, cursor = follow(get, clock, answer["next"], polls=5)
    assert seen == []                                 # still no event twice


def test_a_cursor_left_for_minutes_starts_again_and_says_so(app, get, clock):
    cursor = get()["next"]
    app.engine.add("live", [event(n, NOW + 5 + n) for n in range(400)])
    clock.advance(600)
    answer = get(after=cursor, limit=3)
    assert answer["reset"] is True and "starts again" in answer["meta"]["notes"][0]
    assert ids(answer) == ["e-00397", "e-00398", "e-00399"]
    assert get(after=answer["next"])["reset"] is False


# --------------------------------------------------------------------------- the request


def test_the_filter_the_index_and_start_narrow_the_tail(app, get, clock):
    app.engine.add("other", [event(50, NOW - 5)])
    cursor = get(query="user.name=bob")["next"]
    app.engine.add("live", [event(1, NOW + 1, user="bob"), event(2, NOW + 1, user="alice"),
                            event(3, NOW + 1, user="bob", happened=NOW - 7 * 86400)])
    app.engine.add("other", [event(4, NOW + 1, user="bob")])
    clock.advance(2)
    assert ids(get(query="user.name=bob", after=cursor)) == ["e-00001", "e-00003"]
    # Every index the caller reads, when none is named.
    everything = get(index=None, query="user.name=bob", limit=10)
    assert sorted(ids(everything)) == ["e-00001", "e-00003", "e-00004"]
    assert sorted(everything["meta"]["indexes"]) == ["live", "other"]
    # `start` leaves out events whose own time is older.
    recent = get(query="user.name=bob", start="-1d")
    assert ids(recent) == ["e-00001"]


def test_post_takes_the_same_fields(app, api, clock):
    app.engine.add("live", [event(1, NOW - 3, user="bob"), event(2, NOW - 2)])
    first = api("POST", URL, {"query": "user.name=bob", "index": "live", "limit": 5})
    assert first.status == 200, data(first)
    assert ids(data(first)) == ["e-00001"]
    app.engine.add("live", [event(3, NOW + 1, user="bob")])
    clock.advance(2)
    again = data(api("POST", URL, {"query": "user.name=bob", "indexes": ["live"],
                                   "after": data(first)["next"]}))
    assert ids(again) == ["e-00003"]


@pytest.mark.parametrize("query", [
    "user.name=bob | stats count()",
    "* | head 5",
    "user.name=bob | sort _time",
    "user.name in {{ _index=live | stats count() by user.name }}",
])
def test_a_query_with_stages_is_refused_and_told_where_to_go(get, query):
    refused = get(expect=400, query=query)["error"]
    assert refused["code"] == "unsupported_query" and refused["field"] == "query"
    assert "filter only" in refused["message"] and "POST /v1/query" in refused["message"]


def test_parameters_the_endpoint_does_not_take_are_refused(api, get):
    refused = get(expect=400, end="-1m")["error"]
    assert refused["field"] == "end" and "after" in refused["accepted"]
    assert get(expect=400, max_scan=5)["error"]["field"] == "max_scan"
    posted = api("POST", URL, {"query": "*", "index": "live", "buckets": 10})
    assert posted.status == 400 and data(posted)["error"]["field"] == "buckets"
    assert api("POST", URL, {"query": "*", "after": 7}).status == 400
    assert get(expect=400, query="user.name=(")["error"]["code"] == "invalid_query"
    assert "unknown index" in get(expect=400, index="nope")["error"]["message"]


def test_a_cursor_that_was_changed_is_refused(app, get, clock):
    app.engine.add("live", [event(n, NOW - 5 + n) for n in range(5)])
    good = get()["next"]
    flipped = good[:-2] + ("AA" if not good.endswith("AA") else "BB")
    for bad in (flipped, good[:10], good + "A", "not-a-cursor", "!!!", good[1:], "x" * 9000):
        refused = get(expect=400, after=bad)["error"]
        assert refused["code"] == "invalid_cursor" and refused["field"] == "after", bad
    # A cursor is good for its own query, index and start only.
    for other in ({"query": "user.name=bob"}, {"index": "live,other"}, {"start": "-1h"}):
        app.engine.add("other", [])
        assert get(expect=400, after=good, **other)["error"]["code"] == "invalid_cursor"
    assert get(after=good)["items"] == []


def test_a_cursor_cannot_be_made_by_hand(get):
    forged = live.encode_cursor(b"\x00" * 6, (NOW * 1000000, ""), [])
    assert get(expect=400, after=forged)["error"]["code"] == "invalid_cursor"
    with pytest.raises(Exception):
        live.decode_cursor(live.encode_cursor(live.fingerprint("*", None),
                                              ((NOW + 99999) * 1000000, ""), []),
                           live.fingerprint("*", None), NOW)


# --------------------------------------------------------------------------- cost


class Counting(FakeEngine):
    """Records what the query layer asks the engine."""

    def search(self, names, body, *rest, **more):
        self.__dict__.setdefault("asked", []).append(("search", body))
        return FakeEngine.search(self, names, body, *rest, **more)

    def field_types(self, names, fields=None, *rest, **more):
        self.__dict__.setdefault("asked", []).append(("fields", sorted(fields or [])))
        return FakeEngine.field_types(self, names, fields, *rest, **more)


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_a_call_is_one_search_with_a_range_on_the_ingest_time(clock, profile):
    engine = Counting()
    engine.create_index("live", profile=profile)
    app = FakeApp(now=clock, engine=engine)
    routes = _router()

    def send(method, url):
        return call(app, routes, method, url)
    engine.add("live", [event(1, NOW - 4.75, user="bob"), event(2, NOW - 4.75)])
    first = data(send("GET", URL + "?index=live&query=user.name%3Dbob"))
    assert ids(first) == ["e-00001"] and first["meta"]["exact"] is True
    engine.add("live", [event(3, NOW + 1.25, user="bob")])
    clock.advance(2)
    engine.asked[:] = []
    answer = data(send("GET", URL + "?index=live&query=user.name%3Dbob&after=" + first["next"]))
    assert ids(answer) == ["e-00003"]
    assert answer["meta"]["exact"] is True and answer["meta"]["partial"] is False
    searches = [body for kind, body in engine.asked if kind == "search"]
    assert len(searches) == 1
    # The cursor stands at NOW - 40 s and the guard stretch begins 60 s below it: the
    # engine gets that as a whole second.
    assert {"range": {"_ingest_time": {"gte": stamp(NOW - 100)}}} in \
        searches[0]["query"]["bool"]["filter"]
    # The field metadata the query layer reads for a filter on an event field.
    assert [fields for kind, fields in engine.asked if kind == "fields"] == [["user.name"]]
    assert answer["meta"]["engine_queries"] == 2
    # No event field in the filter: the search is the only request.
    plain = data(send("GET", URL + "?index=live"))
    engine.asked[:] = []
    plain = data(send("GET", URL + "?index=live&after=" + plain["next"]))
    assert [kind for kind, _ in engine.asked] == ["search"] and \
        plain["meta"]["engine_queries"] == 1
    service.get(app).stop()


# --------------------------------------------------------------------------- settle


def test_the_settle_interval_follows_the_commit_timeout_of_the_indexes(app, get, clock):
    app.engine.create_index("slow")
    app.engine.set_commit_timeout("live", 5)
    app.engine.set_commit_timeout("slow", 30)
    assert get()["settle_ms"] == 30000                             # never under 30 s
    assert get(index="slow")["settle_ms"] == 100000               # 3 x 30 s + 10 s
    assert get(index="live,slow")["settle_ms"] == 100000          # the slowest decides
    # Read from the engine once in five minutes for each index.
    app.engine.set_commit_timeout("live", 20)
    assert get()["settle_ms"] == 30000
    clock.advance(301)
    assert get()["settle_ms"] == 70000


def test_an_engine_that_does_not_say_uses_the_server_setting(clock):
    class Silent(FakeEngine):
        commit_timeout = None
    app = FakeApp(now=clock, engine=Silent())
    app.engine.create_index("live")
    tail = service.get(app).tail
    assert tail.settle_seconds(["live"]) == 40.0
    app.config = {"commit_timeout_secs": 12}
    tail._commits.clear()
    assert tail.settle_seconds(["live"]) == 46.0
    service.get(app).stop()


def test_the_quickwit_client_reads_the_commit_timeout_from_the_index_config():
    class Recorded(QuickwitEngine):
        def __init__(self, config):
            QuickwitEngine.__init__(self, "http://engine.invalid:7280")
            self.config, self.sent = config, []

        def _request(self, method, path, body=None, content_type="application/json"):
            self.sent.append((method, path))
            return {"index_config": self.config}
    engine = Recorded({"indexing_settings": {"commit_timeout_secs": 5}})
    assert engine.commit_timeout("live") == 5.0
    assert engine.sent == [("GET", "/indexes/" + engine_index_id("live"))]
    assert Recorded({"indexing_settings": {}}).commit_timeout("live") == 60.0   # its default
    assert Recorded({}).commit_timeout("live") == 60.0


# --------------------------------------------------------------------------- audit, rate


def test_a_tail_is_audited_when_it_starts_and_then_once_a_minute(app, get, clock):
    cursor = get(query="user.name=bob")["next"]
    assert [(item["action"], item["detail"]["started"], item["detail"]["polls"])
            for item in app.audit_log] == [("query.tail", True, 1)]
    assert app.audit_log[0]["detail"]["query"] == "_index=live user.name=bob"
    app.engine.add("live", [event(1, NOW + 1, user="bob"), event(2, NOW + 30, user="bob")])
    seen, cursor = follow(get, clock, cursor, polls=29, query="user.name=bob")      # 58 s
    assert seen == ["e-00001", "e-00002"] and len(app.audit_log) == 1
    seen, cursor = follow(get, clock, cursor, polls=2, query="user.name=bob")       # 62 s
    assert len(app.audit_log) == 2
    detail = app.audit_log[1]["detail"]
    assert detail["started"] is False and detail["polls"] == 30 and detail["events"] == 2
    # Another query is another tail.
    get(query="user.name=alice")
    assert len(app.audit_log) == 3 and app.audit_log[2]["detail"]["started"] is True
    # Usage is recorded with the audit event, not for each call.
    queries = [item for item in app.usage_log if item["metric"] == "queries"]
    assert [(item["amount"], item["source"]) for item in queries] == [(1, "tail"), (30, "tail"),
                                                                      (1, "tail")]


def test_the_last_calls_of_a_tail_are_recorded_when_it_stops(app, get, clock, tail):
    cursor = get()["next"]
    follow(get, clock, cursor, polls=5)
    assert len(app.audit_log) == 1
    clock.advance(30)
    assert tail.tick(clock.now) == 0                 # polled less than a minute ago
    clock.advance(40)
    assert service.get(app).tick(clock.now) is None and len(app.audit_log) == 2
    detail = app.audit_log[1]["detail"]
    assert detail["ended"] is True and detail["polls"] == 5
    assert tail.tick(clock.now + 100) == 0           # nothing left to record


def test_a_caller_that_polls_too_fast_is_slowed_down(app, get, clock, tail, user):
    tail.rate_burst, tail.rate_per_second = 3.0, 1.0
    cursor = get()["next"]
    assert get(after=cursor)["items"] == [] and get(after=cursor)["items"] == []
    refused = get(expect=429, after=cursor)["error"]
    assert refused["code"] == "rate_limited" and refused["bucket"] == "tail"
    assert refused["retry_after"] == 1
    # Another caller has their own allowance; this one has it back after a moment.
    other = user("ann", "analyst")
    assert get(principal=other)["items"] == []
    clock.advance(2)
    assert get(after=cursor)["items"] == []


# --------------------------------------------------------------------------- data scope

server = pytest.importorskip("trailgrep.server")


@pytest.fixture
def real(tmp_path):
    engine = FakeEngine()
    for name in ("live", "secret"):
        engine.create_index(name)
    logs = []
    made = server.App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=Clock(),
                      log=logs.append, route_modules=("query", "indexes", "lifecycle"),
                      service_modules=("trailgrep.queryapi.service", "trailgrep.lifecycle.service"),
                      auth_overrides={"password_iterations": 1000},
                      env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})
    made.test_logs, made.clock = logs, made._clock
    yield made
    found = made.services.get("queryapi")
    if found is not None:
        found.stop()
    made.close()


def member(app, username, *roles, **custom):
    names = list(roles)
    if custom:
        body = {"name": "role-%s" % username, "permissions": ["query:run", "indexes:read"],
                "indexes": ["live"]}
        body.update(custom)
        app.store.create("roles", body)
        names.append(body["name"])
    record = app.auth.create_user(username, roles=names)
    return Principal("user", user_id=record.id, username=username)


def ask(app, principal, **params):
    url = URL + "?" + "&".join("%s=%s" % (name, quote(str(value), safe=""))
                               for name, value in params.items())
    return call(app, app.router, "GET", url, principal=principal)


def audited(app):
    events = app.store.drain_audit(10000)
    app.store.ack_audit([item["id"] for item in events])
    return [item["action"] for item in events]


def test_the_tail_stays_inside_the_callers_data_scope(real):
    admin = member(real, "root", "admin")
    scoped = member(real, "sam", indexes=["live"])
    filtered = member(real, "fay", restriction_filter="user.name=bob")
    masked = member(real, "max", masked_fields=["sourceIPAddress"])
    cursors = dict((who.username, data(ask(real, who))["next"])
                   for who in (admin, scoped, filtered, masked))
    real.engine.add("live", [event(1, NOW + 1, user="bob"), event(2, NOW + 1, user="alice")])
    real.engine.add("secret", [event(3, NOW + 1, user="bob")])
    real.clock.advance(2)

    def poll(who, **params):
        response = ask(real, who, after=cursors[who.username], **params)
        assert response.status == 200, data(response)
        return data(response)["items"]
    assert sorted(item["_id"] for item in poll(admin)) == ["e-00001", "e-00002", "e-00003"]
    assert [item["_id"] for item in poll(scoped)] == ["e-00001", "e-00002"]
    assert [item["_id"] for item in poll(filtered)] == ["e-00001"]
    shown = poll(masked)
    assert [item["_id"] for item in shown] == ["e-00001", "e-00002"]
    assert all("sourceIPAddress" not in item for item in shown)
    # An index outside the scope, a masked field in the filter, a role without search.
    assert ask(real, scoped, index="secret").status == 403
    assert ask(real, masked, query="sourceIPAddress=198.51.100.2").status in (400, 403)
    nobody = member(real, "nat", permissions=["indexes:read"])
    assert ask(real, nobody).status == 403


def test_a_role_that_hides_the_fields_of_the_cursor(real):
    # `_id` hidden: an event is known by what it shows, and still comes once.
    blind = member(real, "ida", masked_fields=["_id"])
    cursor = data(ask(real, blind))["next"]
    real.engine.add("live", [event(n, NOW + 1) for n in range(3)])
    numbers = []
    for _ in range(10):
        real.clock.advance(2)
        answer = data(ask(real, blind, after=cursor))
        cursor = answer["next"]
        assert all("_id" not in item for item in answer["items"])
        numbers.extend(item["n"] for item in answer["items"])
    assert sorted(numbers) == [0, 1, 2]           # same instant: the order is arbitrary
    # `_ingest_time` hidden: no order to tail by, and the refusal says so.
    refused = ask(real, member(real, "ian", masked_fields=["_ingest_time"]))
    assert refused.status == 403 and data(refused)["error"]["code"] == "masked_field"
    assert "Live tail" in data(refused)["error"]["message"]


def test_on_the_server_a_tail_writes_one_audit_event_not_one_for_each_call(real):
    admin = member(real, "root", "admin")
    audited(real)
    cursor = data(ask(real, admin, index="live"))["next"]
    real.engine.add("live", [event(1, NOW + 1)])
    for _ in range(10):
        real.clock.advance(2)
        cursor = data(ask(real, admin, index="live", after=cursor))["next"]
    assert audited(real) == ["query.tail"]
    real.clock.advance(60)
    ask(real, admin, index="live", after=cursor)
    assert audited(real) == ["query.tail"]
    # The same with POST.
    body = {"query": "user.name=bob", "index": "live"}
    cursor = data(call(real, real.router, "POST", URL, body, principal=admin))["next"]
    for _ in range(5):
        real.clock.advance(2)
        answer = call(real, real.router, "POST", URL, dict(body, after=cursor), principal=admin)
        cursor = data(answer)["next"]
    assert audited(real) == ["query.tail"]


def test_events_being_deleted_do_not_show_in_a_tail(real):
    admin = member(real, "root", "admin")
    real.engine.add("live", [event(n, NOW - 20 + n, user="bob" if n % 2 else "alice")
                             for n in range(6)])
    deletions = "/v1/indexes/live/deletions"
    preview = data(call(real, real.router, "POST", deletions,
                        {"query": "user.name=bob", "dry_run": True}, principal=admin))
    made = call(real, real.router, "POST", deletions,
                {"query": "user.name=bob", "reason": "Erasure request 9",
                 "confirm": preview["count"]}, principal=admin)
    assert made.status == 201, data(made)
    first = data(ask(real, admin, index="live"))
    assert [item["_id"] for item in first["items"]] == ["e-00000", "e-00002", "e-00004"]
