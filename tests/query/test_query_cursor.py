"""Reading on after the last event of a result: `execute(..., after=result.cursor)`.

One call returns at most `limit` events. The time range cannot be moved inside a second,
so a caller that pages by time loses events when more of them share one second than one
call returns. With the cursor of a result the next call returns the events that follow
it, whatever their timestamps are. Each engine and each reader of the chunk engine.
"""

import calendar
import time

import pytest

from trailgrep.engine.chunk import native
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import QueryError, execute, parse
from trailgrep.query.result import Result

NOW = calendar.timegm((2026, 12, 24, 12, 0, 0))
START = NOW - 7200
READERS = ["fake", "python", "reference", "native"]


def burst(count, second, tag, fractions=False):
    """`count` events of one second. With `fractions` their times differ by milliseconds."""
    events = []
    for number in range(count):
        when = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(second))
        when += ".%03dZ" % (number % 7) if fractions else "Z"
        events.append({"_time": when, "_type": "test:burst", "key": "%s-%05d" % (tag, number),
                       "n": number, "who": "alice" if number % 3 == 0 else "bob"})
    return events


def parts():
    """300 events: 250 share one second, 100 of those with a millisecond part, and 50
    share another. 101 of them are alice's."""
    return [burst(150, NOW - 600, "a"), burst(100, NOW - 600, "b", fractions=True),
            burst(50, NOW - 900, "c")]


ALL = sorted(event["key"] for part in parts() for event in part)
ALICE = sorted(event["key"] for part in parts() for event in part if event["who"] == "alice")
#: A filter the engine answers alone, one on a field, and one that is checked row by row.
FILTERS = [("_index=prod", ALL), ("_index=prod who=alice", ALICE), ("_index=prod wh*:alice", ALICE)]


def engine_for(reader, tmp_path, monkeypatch):
    if reader == "fake":
        engine = FakeEngine()
        for part in parts():
            engine.add("prod", part)
        return engine
    if reader == "native":
        monkeypatch.delenv(native.MODE_VARIABLE, raising=False)
        if not native.available():
            pytest.skip("the native chunk reader is not built (run native/build.sh)")
        monkeypatch.setenv(native.MODE_VARIABLE, "require")
    else:
        monkeypatch.setenv(native.MODE_VARIABLE, "off")
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0, chunk_rows=40,
                         reference=reader == "reference")
    engine.create_index("prod")
    for part in parts():
        for offset in range(0, len(part), 30):          # several chunks for each second
            engine.ingest("prod", part[offset:offset + 30])
    return engine


def read_all(engine, text, limit, max_scan=200000, between=None):
    """Every event of the query, a call at a time: (events, calls, the last result)."""
    events, after, calls = [], None, 0
    while True:
        options = {} if after is None else {"after": after}
        found = execute(parse(text), engine, START, NOW, limit=limit, max_scan=max_scan,
                        **options)
        calls += 1
        assert len(found.events) <= limit
        events.extend(found.events)
        if found.cursor is None:
            return events, calls, found
        after = found.cursor
        if between is not None:
            between(calls)
        assert calls < 2000, "the read does not end"


def keys(events):
    return sorted(event["key"] for event in events)


@pytest.mark.parametrize("reader", READERS)
def test_reading_on_after_the_cursor_returns_every_event_once(reader, tmp_path, monkeypatch):
    engine = engine_for(reader, tmp_path, monkeypatch)
    for text, wanted in FILTERS:
        for limit in (1, 7, 64, 300, 1000):
            events, calls, _ = read_all(engine, text, limit)
            assert keys(events) == wanted, (text, limit)       # none lost, none twice
            times = [event["_time"][:19] for event in events]
            assert times == sorted(times, reverse=True), (text, limit)   # newest first
            assert calls >= len(wanted) // limit, (text, limit)


@pytest.mark.parametrize("reader", READERS)
def test_a_result_has_a_cursor_only_when_the_read_stopped_before_the_end(reader, tmp_path,
                                                                         monkeypatch):
    engine = engine_for(reader, tmp_path, monkeypatch)
    whole = execute(parse("_index=prod"), engine, START, NOW, limit=1000)
    assert len(whole.events) == 300 and whole.cursor is None
    # Exactly as many as there are: the read stopped at the last one, and nothing follows.
    full = execute(parse("_index=prod"), engine, START, NOW, limit=300)
    assert len(full.events) == 300 and full.cursor is not None
    rest = execute(parse("_index=prod"), engine, START, NOW, limit=300, after=full.cursor)
    assert rest.events == [] and rest.cursor is None and rest.meta["more"] is False
    # A table, and events cut by `head`, are not read on.
    assert execute(parse("_index=prod | stats count() by who"), engine, START, NOW).cursor is None
    assert execute(parse("_index=prod | head 3"), engine, START, NOW, limit=2).cursor is None


@pytest.mark.parametrize("reader", READERS)
def test_reading_on_goes_past_a_scan_limit(reader, tmp_path, monkeypatch):
    """A read that stops at `max_scan` says where it stopped; the next one goes on there."""
    engine = engine_for(reader, tmp_path, monkeypatch)
    first = execute(parse("_index=prod wh*:alice"), engine, START, NOW, limit=50, max_scan=40)
    assert first.meta["partial"] is True and 0 < len(first.events) < 50
    assert first.cursor is not None
    events, calls, last = read_all(engine, "_index=prod wh*:alice", 50, max_scan=40)
    assert keys(events) == ALICE and calls >= 3
    assert last.meta["partial"] is False


@pytest.mark.parametrize("reader", ["python", "reference", "native"])
def test_a_merge_between_two_reads_moves_no_event(reader, tmp_path, monkeypatch):
    engine = engine_for(reader, tmp_path, monkeypatch)
    merged = []

    def merge(calls):
        if calls in (3, 9, 20):
            merged.append(engine.compact("prod"))

    events, _, _ = read_all(engine, "_index=prod", 7, between=merge)
    assert keys(events) == ALL
    assert any(merged), "nothing was merged, so the test showed nothing"


@pytest.mark.parametrize("reader", READERS)
def test_events_that_arrive_between_two_reads_are_never_returned_twice(reader, tmp_path,
                                                                        monkeypatch):
    engine = engine_for(reader, tmp_path, monkeypatch)
    late = burst(40, NOW - 600, "late")

    def arrive(calls):
        if calls == 4:
            if reader == "fake":
                engine.add("prod", late)
            else:
                engine.ingest("prod", late)

    events, _, _ = read_all(engine, "_index=prod", 20, between=arrive)
    found = keys(events)
    assert len(found) == len(set(found))                       # none twice
    assert [key for key in found if not key.startswith("late")] == ALL   # none lost


def test_after_takes_the_cursor_of_a_query_without_stages():
    engine = FakeEngine()
    engine.add("prod", burst(30, NOW - 600, "a"))
    first = execute(parse("_index=prod"), engine, START, NOW, limit=10)
    for text in ("_index=prod | head 5", "_index=prod | stats count()",
                 "_index=prod | where n > 3"):
        with pytest.raises(QueryError):
            execute(parse(text), engine, START, NOW, limit=10, after=first.cursor)
    for broken in ("x", 5, [first.cursor[0]], [], {"after": 1}):
        with pytest.raises(QueryError):
            execute(parse("_index=prod"), engine, START, NOW, limit=10, after=broken)


def test_a_client_never_sees_the_cursor():
    engine = FakeEngine()
    engine.add("prod", burst(30, NOW - 600, "a"))
    found = execute(parse("_index=prod"), engine, START, NOW, limit=10)
    assert found.cursor is not None
    assert "cursor" not in found.to_dict() and "cursor" not in found.to_dict()["meta"]
    assert "cursor" not in repr(found)
    # Two results with the same rows are equal, wherever each one stopped.
    assert Result(events=[{"a": 1}], meta={}) == Result(events=[{"a": 1}], meta={}, cursor=[1, 2])
