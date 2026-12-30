"""A move must not call an index verified because the numbers fit.

Equal totals and equal counts per day say how many events each side holds, not which.
These tests give the mover a target that holds other events in the same numbers, in
every way that can happen, and say what must never come back: `ok`.

Fake to fake, and once with the built-in engine. The source is wrapped so that a call
that writes fails the test.
"""

import copy

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.engine.move import (_identity, _tally, move_all, move_index, plan_move,
                                   target_document)

READS = ("search", "list_indexes", "health", "index_exists", "index_caps", "field_types",
         "retention", "commit_timeout", "describe", "calls", "index_uid", "index_origins",
         "commits_immediately")
DAYS = ("2026-12-20", "2026-12-21", "2026-12-22")


class ReadOnly(object):
    """An engine that only lets the reading methods through."""

    def __init__(self, engine):
        self._engine = engine

    def __getattr__(self, name):
        if name not in READS:
            raise AssertionError("the move called %s on the source" % name)
        return getattr(self._engine, name)


def events(count=90, tag="id"):
    """`count` events over three days, a third on each, with ids `<tag>-00000` ..."""
    return [{"_time": "%sT%02d:%02d:00Z" % (DAYS[number % 3], number % 24, number % 60),
             "_type": "custom:json", "_id": "%s-%05d" % (tag, number),
             "user": {"name": "user%d" % (number % 5)}, "bytes": number}
            for number in range(count)]


def engine_with(found, name="main"):
    engine = FakeEngine()
    engine.create_index(name)
    engine.ingest(name, [target_document(event) for event in found])
    return engine


def ids(engine, name="main"):
    return sorted(str(event.get("_id")) for event in engine.events(name))


def page_reads(engine, since=0):
    """The searches that read events (not counts) the engine was asked for."""
    return [call for call in engine.calls[since:] if call[1].get("size")]


def on_day(found, day):
    return [event for event in found if event["_time"].startswith(day)]


# ------------------------------------------------------------- an index that is there


def test_other_events_in_equal_numbers_are_not_passed_as_a_copy():
    """The review's case: the target holds as many events on every day as the source,
    and not one of them is an event of the source. The move must not skip it as
    "already there" and report success, and must not touch what the target holds."""
    source = engine_with(events(90))
    target = engine_with(events(90, tag="other"))
    before = copy.deepcopy(target.events("main"))
    # A plan is made from counts and reads no event: it cannot tell.
    asked = len(target.calls)
    assert plan_move(ReadOnly(source), target)[0]["action"] == "skip"
    assert page_reads(target, asked) == []

    found = move_all(ReadOnly(source), target)

    report = found["indexes"][0]
    assert found["ok"] is False and report["ok"] is False and report["status"] == "differs"
    assert report["source_documents"] == report["target_documents"] == 90
    assert report["day_differences"] == []                      # the counts do agree
    assert report["content_differences"] == [
        {"day": day, "source": 30, "target": 30} for day in DAYS]
    assert report["events_compared"] == 90 and report["copied"] == 0
    said = report["differences"][0]
    assert "3 days of the target hold other events" in said
    assert all(day in said for day in DAYS)
    assert "Nothing was written to it and nothing was deleted" in said and "force" in said
    assert target.events("main") == before
    # Deleting it is for the person who runs the move to decide.
    forced = move_all(ReadOnly(source), target, force=True)
    assert forced["ok"] is True and ids(target) == ids(source)


def test_an_event_left_out_and_another_one_twice_are_found():
    """The counts of a day fit when one event is missing and another is there twice.
    That is not a copy."""
    found = events(90)
    wrong = [event for event in found if event["_id"] != "id-00003"] + [found[6]]
    source, target = engine_with(found), engine_with(wrong)
    assert len(on_day(wrong, DAYS[0])) == len(on_day(found, DAYS[0])) == 30

    report = move_index(ReadOnly(source), target, "main")

    assert report["ok"] is False and report["status"] == "differs"
    assert report["content_differences"] == [{"day": DAYS[0], "source": 30, "target": 30}]
    assert "1 day of the target holds other events" in report["differences"][0]
    assert DAYS[1] not in report["differences"][0]
    assert len(target.events("main")) == 90


def test_duplicates_do_not_cancel_each_other_out():
    """A day with B, B, C on the source and A, A, C on the target: the same number,
    and a digest that combines by exclusive or is the same for both (each pair cancels
    itself). The tally must tell them apart."""
    def event(ident):
        return {"_time": "2026-12-20T10:00:00Z", "_id": ident, "n": 1}
    ours = [event("b"), event("b"), event("c")]
    theirs = [event("a"), event("a"), event("c")]
    assert _tally(ours) != _tally(theirs) and _tally(ours)[0] == _tally(theirs)[0] == 3
    assert _tally(ours) == _tally(list(reversed(ours)))          # the order does not matter
    assert _tally(ours[:1], _tally(ours[1:])) == _tally(ours)    # nor how it was paged
    assert _tally([event("b")]) != _tally([event("b"), event("b")])

    source, target = engine_with(ours), engine_with(theirs)
    report = move_index(ReadOnly(source), target, "main")
    assert report["ok"] is False and report["status"] == "differs"
    assert report["content_differences"] == [{"day": DAYS[0], "source": 3, "target": 3}]
    # The same events, duplicates and all, are a copy.
    again = move_index(ReadOnly(source), engine_with(list(reversed(ours))), "main")
    assert again["ok"] is True and again["status"] == "skipped"


def test_a_move_does_not_go_on_onto_a_day_of_foreign_events():
    """One day of the target has the right count and other events, the other days are
    missing. That looks like a move that stopped between two days. Going on would
    report a mixed index as moved; nothing may be written."""
    found = events(90)
    foreign = on_day(events(90, tag="other"), DAYS[0])
    source, target = engine_with(found), engine_with(foreign)
    assert plan_move(ReadOnly(source), target)[0]["action"] == "resume"

    report = move_index(ReadOnly(source), target, "main")

    assert report["ok"] is False and report["status"] == "differs" and report["copied"] == 0
    assert report["content_differences"] == [{"day": DAYS[0], "source": 30, "target": 30}]
    assert ids(target) == sorted(event["_id"] for event in foreign)
    # A day that is there with the same events is gone on from, as before.
    target = engine_with(on_day(found, DAYS[0]))
    report = move_index(ReadOnly(source), target, "main")
    assert report["ok"] is True and report["status"] == "moved" and report["copied"] == 60
    assert report["events_compared"] == 90 and ids(target) == ids(source)


def test_an_index_whose_days_cannot_be_read_is_compared_as_one_piece():
    """Without counts per day only the totals are compared. Equal totals must not
    verify either."""
    class NoDays(FakeEngine):
        def search(self, indexes, body, start=None, end=None):
            if "aggs" in body:
                raise EngineError("engine returned 400: too many buckets", status=400)
            return FakeEngine.search(self, indexes, body, start, end)

    source, target = NoDays(), NoDays()
    for engine, tag in ((source, "id"), (target, "other")):
        engine.create_index("main")
        engine.ingest("main", [target_document(event) for event in events(40, tag)])

    report = move_index(ReadOnly(source), target, "main")

    assert report["ok"] is False and report["status"] == "differs"
    assert report["content_differences"] == [{"day": None, "source": 40, "target": 40}]
    assert "the target holds other events than the source" in report["differences"][0]
    same = NoDays()
    assert move_index(ReadOnly(source), same, "main")["ok"] is True
    assert move_index(ReadOnly(source), same, "main")["status"] == "skipped"


def test_the_built_in_engine_with_one_other_event_is_not_verified(tmp_path):
    """The review's check as it was run: two folders of the built-in engine, one event
    each on the same day, with different ids."""
    from trailgrep.engine.chunk.engine import ChunkEngine

    source, target = [ChunkEngine(str(tmp_path / name), scan_workers=0) for name in "ab"]
    for engine, ident in ((source, "original"), (target, "unrelated")):
        engine.create_index("test")
        assert engine.ingest("test", [{"_time": "2026-12-20T10:01:00Z", "_type": "custom:json",
                                       "_id": ident, "n": 1}])["ingested"] == 1

    found = move_all(source, target, settle_seconds=0)

    def held(engine):
        hits = engine.search(["test"], {"size": 10, "query": {"match_all": {}}})["hits"]["hits"]
        return [hit["_source"]["_id"] for hit in hits]
    assert found["ok"] is False and found["indexes"][0]["status"] == "differs"
    assert found["indexes"][0]["content_differences"][0]["day"] == "2026-12-20"
    assert held(source) == ["original"] and held(target) == ["unrelated"]
    assert move_all(source, target, settle_seconds=0, force=True)["ok"] is True
    assert held(target) == ["original"]


# ------------------------------------------------------------------- after the copy


def test_a_target_that_stored_other_events_than_it_was_sent_is_found():
    """A target that takes every event, says so, and keeps one of them twice in place
    of another has the right counts. The move must not report it as verified."""
    class Garbling(FakeEngine):
        def ingest(self, name, found, commit="auto", retries=60):
            found = list(found)
            kept = [found[0] if event["_id"] == "id-00004" else event for event in found]
            FakeEngine.ingest(self, name, kept, commit, retries)
            return {"ingested": len(found), "rejected": 0}

    source, target = engine_with(events(90)), Garbling()

    found = move_all(ReadOnly(source), target, page=1000)

    report = found["indexes"][0]
    assert found["ok"] is False and report["status"] == "moved" and report["copied"] == 90
    assert report["source_documents"] == report["target_documents"] == 90
    assert report["day_differences"] == []
    assert report["content_differences"] == [{"day": DAYS[1], "source": 30, "target": 30}]
    assert DAYS[1] in report["differences"][0] and report["events_compared"] == 90


def test_events_without_an_id_are_compared_by_their_fields():
    """An index whose events have no `_id` (the audit log) is compared field by field:
    the same number of events with one value changed is not a copy."""
    def entries(changed=None):
        return [{"_time": "2026-12-20T10:%02d:00Z" % number, "_type": "trailgrep:audit",
                 "action": "user.login" if number != changed else "user.delete",
                 "actor": {"name": "user%d" % (number % 3)}} for number in range(20)]

    source = engine_with(entries(), "audit")
    report = move_index(ReadOnly(source), engine_with(entries(changed=7), "audit"), "audit")
    assert report["ok"] is False and report["status"] == "differs"
    assert report["content_differences"] == [{"day": DAYS[0], "source": 20, "target": 20}]
    target = FakeEngine()
    assert move_index(ReadOnly(source), target, "audit")["ok"] is True
    assert move_index(ReadOnly(source), target, "audit")["status"] == "skipped"


# --------------------------------------------------------------- what an event is


def test_an_event_is_the_same_event_in_whatever_spelling_an_engine_hands_it_back():
    """The comparison must not fail a good copy either: engines hand the same event
    back in different spellings, and the fields the move builds are no part of it."""
    event = {"_time": "2026-12-20T10:00:00Z", "_id": "0123456789abcdef", "n": 1}
    for spelled in ("2026-12-20T10:00:00.000Z", "2026-12-20T10:00:00.999999+00:00",
                    "2026-12-20T15:30:00+05:30"):
        assert _identity(dict(event, _time=spelled)) == _identity(event), spelled
    assert _identity(dict(event, _all=["x"], _long=["note"], n=2)) == _identity(event)
    assert _identity(dict(event, _id="0123456789abcdee")) != _identity(event)
    assert _identity(dict(event, _time="2026-12-20T10:00:01Z")) != _identity(event)
    # Without an id: the time and every field count. A timestamp in a field is not
    # compared, because an engine may hand it back as another text (its instant in UTC,
    # and wrapped into the range the engine holds when it is centuries away).
    plain = {"_time": "2026-12-20T10:00:00Z", "seen_at": "2026-12-20T10:00:00.500+05:30",
             "born": "0001-01-01T00:00:00Z", "bytes": 10, "tags": ["a", "b"],
             "user": {"name": "ann", "id": 7}}
    respelled = {"user": {"id": 7.0, "name": "ann"}, "tags": ["a", "b"], "bytes": 10.0,
                 "seen_at": "2026-12-20T04:30:00.5Z", "born": "1754-08-30T22:43:41.128654848Z",
                 "_time": "2026-12-20T10:00:00.000Z", "_all": ["ann"]}
    assert _identity(respelled) == _identity(plain)
    for change in ({"bytes": 11}, {"tags": ["b", "a"]}, {"user": {"name": "ann", "id": 8}},
                   {"_time": "2026-12-20T10:00:01Z"}, {"seen_at": "yesterday"},
                   {"extra": None}):
        assert _identity(dict(plain, **change)) != _identity(plain), change


# -------------------------------------------------------------------- what it costs


def test_the_events_are_read_only_when_the_counts_agree():
    """Counts are the first test and the cheap one. A target that holds another number
    of events has failed already and is not read through."""
    source = engine_with(events(90))
    target = engine_with(events(90)[:50])
    asked = len(target.calls)
    report = move_index(ReadOnly(source), target, "main")
    assert report["ok"] is False and report["status"] == "differs"
    assert report["events_compared"] == 0 and report["content_differences"] == []
    assert page_reads(target, asked) == [] and page_reads(source) == []


def test_a_move_reads_the_source_twice_and_the_target_once():
    """The price of comparing the events: one read of the target after the copy, and
    a second read of the source, which may have changed while it was copied (what the
    copy is compared with is the source as it is at the end). A second run copies
    nothing and reads both sides once."""
    source, target = engine_with(events(90)), FakeEngine()
    source.calls[:] = []
    report = move_index(ReadOnly(source), target, "main", page=20)
    assert report["ok"] is True and report["events_compared"] == 90
    # Thirty events a day in pages of twenty: two reads for each of three days.
    assert len(page_reads(source)) == 12 and len(page_reads(target)) == 6

    source.calls[:] = []
    target.calls[:] = []
    again = move_index(ReadOnly(source), target, "main", page=20)
    assert again["ok"] is True and again["status"] == "skipped"
    assert again["events_compared"] == 90 and again["copied"] == 0
    assert len(page_reads(source)) == 6 and len(page_reads(target)) == 6


@pytest.mark.parametrize("page", [1, 7, 1000])
def test_the_page_size_does_not_change_the_verdict(page):
    """However the two sides are paged, the same events compare equal and others do
    not."""
    source = engine_with(events(60))
    assert move_index(ReadOnly(source), engine_with(list(reversed(events(60)))), "main",
                      page=page)["ok"] is True
    assert move_index(ReadOnly(source), engine_with(events(60, tag="other")), "main",
                      page=page)["ok"] is False
