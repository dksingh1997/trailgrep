"""A source that changes while it is moved (`trailgrep.engine.move`).

Whoever moves a deployment is told to stop the server first. Something that still
writes to the engine in use (a second server, an ingest on a timer) is easy to forget,
and the move must then not call a copy verified that is not one. So it looks at the
source again after the copy: it reads the events of each day once more, counts the
index a last time, and counts every index once more when all of them are done.

The moment of a change is forced, not timed: the source is wrapped, and does what the
test says just before it answers a request the test picks.
"""

import calendar

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.engine.move import move_all, move_index

from test_engine_move import READS, events

DAYS = ("2026-12-20", "2026-12-21", "2026-12-22")


def day(number):
    """The first second of that day of December 2026: how the move names a day."""
    return calendar.timegm((2026, 12, number, 0, 0, 0))


def late(number, name="late"):
    """An event with a time on that day that was not there when the move began."""
    return {"_time": "2026-12-%02dT05:05:05Z" % number, "_type": "custom:json",
            "_id": "%s-%d" % (name, number), "msg": "arrived while the index was copied"}


def no_wait(seconds):
    pass


class Busy(object):
    """A source with something beside the move that still changes it. Only the reading
    methods are let through, as for every source of a move.

    `before(test, action)`: just before the source answers the first search for which
    `test(names, body, start, end)` is true, `action()` runs, once."""

    def __init__(self, engine):
        self._engine = engine
        self._waiting = []
        self.read = []          # (index, first second of the span) of every page read

    def __getattr__(self, name):
        if name not in READS:
            raise AssertionError("the move called %s on the source" % name)
        return getattr(self._engine, name)

    def before(self, test, action):
        self._waiting.append((test, action))

    def search(self, names, body, start=None, end=None):
        if body.get("size"):
            self.read.append((names[0], start))
        for item in list(self._waiting):
            if item[0](names, body, start, end):
                self._waiting.remove(item)
                item[1]()
        return self._engine.search(names, body, start, end)


def reading(number, name="main"):
    """The move asks for the first events of that day of the index."""
    return lambda names, body, start, end: bool(body.get("size")) and names == [name] \
        and start == day(number) and "search_after" not in body


def counting(number):
    """The move counts an index by day for the `number`-th time."""
    seen = []

    def test(names, body, start, end):
        if "aggs" in body:
            seen.append(names)
        return "aggs" in body and len(seen) == number

    return test


def filled(count=120, name="main"):
    """An engine with one index: `count` events, a third of them on each of three days."""
    engine = FakeEngine()
    engine.create_index(name, profile="full")
    engine.ingest(name, events(count))
    return engine


def remove(engine, ident, name="main"):
    """Delete one event of the index, at once."""
    engine.delete_matching(name, '_id:"%s"' % ident)
    assert engine.mature(name) == 1


def moved(source, target, **more):
    return move_index(source, target, "main", sleep=no_wait, **more)


# ------------------------------------------------------- one index, while it is copied


def test_an_event_that_reaches_a_day_that_was_copied_already_is_not_verified():
    """The copy lacks the event, and the count of the source from before the copy does
    not hold it either: equal counts, and a copy that is not one."""
    inner, target = filled(), FakeEngine()
    source = Busy(inner)
    source.before(reading(21), lambda: inner.ingest("main", [late(20)]))

    report = moved(source, target)

    assert len(inner.events("main")) == 121 and len(target.events("main")) == 120
    assert report["ok"] is False and report["status"] == "moved"
    assert (report["source_documents"], report["target_documents"]) == (121, 120)
    assert report["source_changes"] == [{"day": "2026-12-20", "then": 40, "now": 41}]
    said = report["differences"]
    assert said[0].startswith("the source changed while the index was copied: it held 120 "
                              "events when the move began and holds 121 now (2026-12-20: "
                              "40 then, 41 now)")
    assert "run the move again" in said[0]
    assert "the source holds 121 events and the target 120" in said
    assert report["day_differences"] == [{"day": "2026-12-20", "source": 41, "target": 40}]
    assert target.index_origins("main") == [] and not report.get("origins_kept")


def test_an_event_that_reaches_a_day_not_yet_copied_is_in_the_copy_and_is_told():
    """The copy holds the event, and the index is still not called verified: something
    writes to the source, and what it writes next is not in the copy."""
    inner, target = filled(), FakeEngine()
    source = Busy(inner)
    source.before(reading(20), lambda: inner.ingest("main", [late(22)]))

    report = moved(source, target)

    assert len(inner.events("main")) == 121 and len(target.events("main")) == 121
    assert report["ok"] is False
    assert (report["source_documents"], report["target_documents"]) == (121, 121)
    assert report["source_changes"] == [{"day": "2026-12-22", "then": 40, "now": 41}]
    assert len(report["differences"]) == 1 and "the source changed" in report["differences"][0]
    assert target.index_origins("main") == []


def test_a_source_that_nobody_writes_to_is_verified_and_whole():
    inner, target = filled(), FakeEngine()
    source = Busy(inner)

    report = moved(source, target)

    assert report["ok"] is True and report["differences"] == []
    assert report["source_changes"] == []
    assert (report["source_documents"], report["target_documents"]) == (120, 120)
    assert sorted(event["_id"] for event in target.events("main")) == \
        sorted(event["_id"] for event in inner.events("main"))
    assert [entry["uid"] for entry in target.index_origins("main")] == [inner.index_uid("main")]


def test_an_event_that_is_deleted_from_a_day_that_was_copied_already_is_not_verified():
    """The copy holds an event that the source deleted: it is no copy of it."""
    inner, target = filled(), FakeEngine()
    source = Busy(inner)
    source.before(reading(21), lambda: remove(inner, "id-00000"))

    report = moved(source, target)

    assert len(inner.events("main")) == 119 and len(target.events("main")) == 120
    assert report["ok"] is False
    assert report["source_changes"] == [{"day": "2026-12-20", "then": 40, "now": 39}]
    assert "it held 120 events when the move began and holds 119 now" in report["differences"][0]


def test_one_event_that_arrives_while_another_is_deleted_does_not_hide_behind_the_count():
    """The counts of the source are what they were, on every day. Its events are not."""
    inner, target = filled(), FakeEngine()
    source = Busy(inner)

    def swap():
        remove(inner, "id-00000")
        inner.ingest("main", [late(20)])

    source.before(reading(21), swap)

    report = moved(source, target)

    assert len(inner.events("main")) == 120 and len(target.events("main")) == 120
    assert report["ok"] is False
    assert (report["source_documents"], report["target_documents"]) == (120, 120)
    assert report["source_changes"] == [{"day": "2026-12-20", "then": 40, "now": 40}]
    assert report["differences"] == [
        "the source changed while the index was copied: it holds as many events as when "
        "the move began, and other ones (2026-12-20: 40 then, 40 now). Something still "
        "writes to it or deletes from it. Stop that and run the move again"]
    assert target.index_origins("main") == []


def test_a_day_that_is_on_the_target_already_is_read_again_after_the_others_were_copied():
    """A move that goes on where an earlier one stopped compares the days that are
    there before it copies the others, which takes a while."""
    inner, target = filled(), FakeEngine()
    target.create_index("main", profile="full")
    target.ingest("main", [event for event in events(120)
                           if event["_time"].startswith("2026-12-20")])
    source = Busy(inner)
    source.before(reading(22), lambda: inner.ingest("main", [late(20)]))

    report = moved(source, target)

    assert report["status"] == "moved" and report["copied"] == 80
    assert report["ok"] is False
    assert report["source_changes"] == [{"day": "2026-12-20", "then": 40, "now": 41}]


def test_an_index_that_is_on_the_target_already_is_not_verified_when_its_source_changes():
    inner, target = filled(), FakeEngine()
    assert moved(inner, target)["ok"] is True
    source = Busy(inner)
    source.before(reading(21), lambda: inner.ingest("main", [late(20)]))

    report = moved(source, target)

    assert report["status"] == "skipped" and report["copied"] == 0
    assert report["ok"] is False
    assert (report["source_documents"], report["target_documents"]) == (121, 120)
    assert report["source_changes"] == [{"day": "2026-12-20", "then": 40, "now": 41}]


class NoDays(FakeEngine):
    """An engine that cannot count by day: its index is copied and compared as one piece."""

    def search(self, indexes, body, start=None, end=None):
        if "aggs" in body:
            raise EngineError("this engine does not count by day", status=400)
        return FakeEngine.search(self, indexes, body, start, end)


def test_an_index_that_is_copied_as_one_piece_is_read_again_as_one_piece():
    inner, target = NoDays(), FakeEngine()
    inner.create_index("main", profile="full")
    inner.ingest("main", events(120))
    source = Busy(inner)
    # The pages are read newest first: an event that is newer than all of them, and
    # arrives when the second page is asked for, is in none.
    source.before(lambda names, body, start, end: "search_after" in body,
                  lambda: inner.ingest("main", [late(23)]))

    report = moved(source, target, page=50)

    assert len(inner.events("main")) == 121 and len(target.events("main")) == 120
    assert report["ok"] is False
    assert report["source_changes"] == [{"day": None, "then": 120, "now": 121}]
    assert "it held 120 events when the move began and holds 121 now." in \
        report["differences"][0]


# -------------------------------------------------------------- when every index is done


def two_indexes():
    inner = filled()
    inner.create_index("other", profile="full")
    inner.ingest("other", events(30))
    return inner


def test_an_index_that_changes_while_a_later_one_is_copied_is_not_verified():
    """`main` is moved and compared first. What reaches it while `other` is copied is
    after its comparison, and before the command says that every index verified."""
    inner, target = two_indexes(), FakeEngine()
    source = Busy(inner)
    source.before(lambda names, body, start, end: bool(body.get("size")) and names == ["other"],
                  lambda: inner.ingest("main", [late(20)]))

    result = move_all(source, target, sleep=no_wait)

    by = dict((report["index"], report) for report in result["indexes"])
    assert result["ok"] is False
    assert by["other"]["ok"] is True and by["other"]["source_changes"] == []
    assert by["main"]["ok"] is False and by["main"]["status"] == "moved"
    assert (by["main"]["source_documents"], by["main"]["target_documents"]) == (121, 120)
    assert by["main"]["source_changes"] == [{"day": "2026-12-20", "then": 40, "now": 41}]
    assert by["main"]["differences"][0].startswith(
        "the source changed after the index was compared: it held 120 events then and "
        "holds 121 now (2026-12-20: 40 then, 41 now)")
    assert target.index_origins("main") == []
    assert [entry["uid"] for entry in target.index_origins("other")] == [inner.index_uid("other")]


def test_an_index_that_is_made_on_the_source_during_the_move_is_named_and_not_verified():
    inner, target = filled(), FakeEngine()
    source = Busy(inner)

    def appear():
        inner.create_index("fresh", profile="full")
        inner.ingest("fresh", events(7))

    source.before(reading(21), appear)

    result = move_all(source, target, sleep=no_wait)

    by = dict((report["index"], report) for report in result["indexes"])
    assert result["ok"] is False and sorted(by) == ["fresh", "main"]
    assert by["main"]["ok"] is True
    assert by["fresh"]["ok"] is False and by["fresh"]["status"] == "new"
    assert (by["fresh"]["source_documents"], by["fresh"]["target_documents"]) == (7, None)
    assert "was not copied" in by["fresh"]["differences"][0]
    assert not target.index_exists("fresh")

    again = move_all(inner, target, sleep=no_wait)       # what the sentence says to do
    assert again["ok"] is True
    assert sorted((report["index"], report["status"]) for report in again["indexes"]) == \
        [("fresh", "moved"), ("main", "skipped")]


def test_an_index_that_was_not_asked_for_is_not_missed_when_it_appears():
    """With names given, the others are none of the move's business."""
    inner, target = filled(), FakeEngine()
    source = Busy(inner)
    source.before(reading(21), lambda: inner.create_index("fresh", profile="full"))

    result = move_all(source, target, names=["main"], sleep=no_wait)

    assert result["ok"] is True and [report["index"] for report in result["indexes"]] == ["main"]


def refuse():
    raise EngineError("the engine is busy", status=503)


@pytest.mark.parametrize("number", [2, 3])
def test_a_source_that_cannot_be_asked_again_is_not_verified(number):
    """The second count is the one after the copy, the third the one at the very end."""
    inner, target = filled(), FakeEngine()
    source = Busy(inner)
    source.before(counting(number), refuse)

    result = move_all(source, target, sleep=no_wait)

    report = result["indexes"][0]
    assert result["ok"] is False and report["ok"] is False
    assert "the engine is busy" in report["differences"][0]
    assert target.index_origins("main") == []

    again = move_all(inner, target, sleep=no_wait)       # the events are there: compared
    assert again["ok"] is True and again["indexes"][0]["status"] == "skipped"


# ------------------------------------------------------------ what whoever runs it does


def test_run_again_after_a_change_that_the_copy_holds_and_it_verifies():
    inner, target = filled(), FakeEngine()
    source = Busy(inner)
    source.before(reading(20), lambda: inner.ingest("main", [late(22)]))
    assert moved(source, target)["ok"] is False

    report = moved(inner, target)                        # the writer is stopped

    assert report["ok"] is True and report["status"] == "skipped" and report["copied"] == 0


def test_run_again_after_a_new_day_and_the_day_is_copied():
    inner, target = filled(), FakeEngine()
    source = Busy(inner)
    source.before(reading(21), lambda: inner.ingest("main", [late(23)]))
    first = moved(source, target)
    assert first["ok"] is False
    assert first["source_changes"] == [{"day": "2026-12-23", "then": 0, "now": 1}]

    report = moved(inner, target)

    assert report["ok"] is True and report["status"] == "moved" and report["copied"] == 1
    assert len(target.events("main")) == 121


def test_run_again_after_a_change_of_a_copied_day_and_the_index_needs_force():
    """A day that the copy holds in part cannot be completed without doubling events:
    the index is copied whole."""
    inner, target = filled(), FakeEngine()
    source = Busy(inner)
    source.before(reading(21), lambda: inner.ingest("main", [late(20)]))
    assert moved(source, target)["ok"] is False

    report = moved(inner, target)

    assert report["ok"] is False and report["status"] == "differs"
    assert "force" in report["differences"][0] and len(target.events("main")) == 120

    report = moved(inner, target, force=True)

    assert report["ok"] is True and len(target.events("main")) == 121


# ------------------------------------------------------------------------ what it costs


def test_the_source_is_read_twice_when_it_is_copied_and_once_when_it_is_only_compared():
    inner, target = filled(), FakeEngine()
    source = Busy(inner)
    assert moved(source, target)["ok"] is True
    once = [("main", day(number)) for number in (20, 21, 22)]
    assert source.read == once + once

    source = Busy(inner)
    assert moved(source, target)["status"] == "skipped"
    assert source.read == once
