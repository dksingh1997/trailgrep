"""The times of the rows of a chunk. A chunk keeps the timestamps of a column as whole
numbers when they share one spelling; `search._View.times` then reads the nanoseconds
from those numbers (`Chunk.stamps`) and spells nothing out. Whatever the spelling, the
times must be the ones `fake._nanos` reads from the strings, or None as before."""

import random
from types import SimpleNamespace

import pytest

from trailgrep.engine.chunk import codec, search
from trailgrep.engine.fake import _nanos


def _stamp(second, fraction="", tail="Z", mark="T", day="2026-12-20"):
    return "%s%s%02d:%02d:%02d%s%s" % (day, mark, second // 3600 % 24, second // 60 % 60,
                                       second % 60, fraction, tail)


def _events(times, shapes=1):
    """One event per time; `shapes` different sets of keys, so that the chunk has that
    many tables and the rows of each lie apart in it."""
    out = []
    for number, text in enumerate(times):
        event = {"_id": "t%05d" % number, "n": number}
        if text is not None:
            event["_time"] = text
        if number % shapes:
            event["extra%d" % (number % shapes)] = "x"
        out.append(event)
    return out


RNG = random.Random(7)
SECONDS = [RNG.randrange(86400) for _ in range(400)]
CASES = {
    # name: (times, the numbers are used)
    "milliseconds": ([_stamp(s, ".%03d" % (s % 1000)) for s in SECONDS], True),
    "whole seconds": ([_stamp(s) for s in SECONDS], True),
    "microseconds": ([_stamp(s, ".%06d" % (s * 7 % 1000000)) for s in SECONDS], True),
    "nanoseconds": ([_stamp(s, ".%09d" % (s * 104729 % 1000000000)) for s in SECONDS], True),
    "one digit": ([_stamp(s, ".%d" % (s % 10)) for s in SECONDS], True),
    "east of UTC": ([_stamp(s, ".250", "+05:30") for s in SECONDS], True),
    "west of UTC": ([_stamp(s, "", "-08:00") for s in SECONDS], True),
    "before 1970": ([_stamp(s, ".5", day="1969-07-20") for s in SECONDS], True),
    "a leap day": ([_stamp(s, day="2024-02-29") for s in SECONDS], True),
    # One value for every row is kept as that value, not as numbers.
    "the same instant": ([_stamp(4711, ".000")] * 50, False),
    "one row": ([_stamp(1)], False),
    "two days": ([_stamp(s, day=("2026-12-20", "2027-01-01")[s % 2]) for s in SECONDS], True),
    "two spellings": ([_stamp(s, tail=("Z", "+00:00")[s % 2]) for s in SECONDS], False),
    "digits that differ": ([_stamp(s, (".5", ".50")[s % 2]) for s in SECONDS], False),
    "a space": ([_stamp(s, mark=" ") for s in SECONDS], True),
    "small letters": ([_stamp(s, ".5", "z", "t") for s in SECONDS], True),
    "not a time": ([_stamp(s) if s % 50 else "yesterday" for s in SECONDS], False),
    "a row without": ([_stamp(s) if s % 50 else None for s in SECONDS], False),
    "beyond 64 bits": ([_stamp(s, day=("2026-12-20", "2300-01-01")[s % 2]) for s in SECONDS],
                       False),
    "a day that is none": ([_stamp(s, day="2026-02-30") for s in SECONDS], False),
}


def _view(blob):
    return search._View(codec.decode_chunk(blob), SimpleNamespace(uid=5, origins=None), "t")


@pytest.mark.parametrize("name", sorted(CASES))
@pytest.mark.parametrize("shapes", [1, 3])
@pytest.mark.parametrize("version", [1, 2])
def test_the_times_are_those_the_strings_give(name, shapes, version):
    times, numbered = CASES[name]
    events = _events(times, shapes)
    write = codec.encode_chunk if version == 2 else codec._encode_one
    view = _view(write(events))
    expected = [_nanos(text) for text in times]
    if any(moment is None for moment in expected):
        expected = None
    assert view.times() == expected
    assert (view._stamped() is not None) == (numbered and expected is not None), name
    # The numbers change nothing for a reader of the strings.
    assert [leaves[0] if leaves else None for leaves in view.column("_time")] == times


def test_a_row_of_a_shape_of_its_own_reads_the_strings():
    times = [_stamp(s, ".125") for s in SECONDS]
    events = _events(times)
    events[17]["only here"] = {"deep": [1, {"er": 2}]}     # kept whole, not in a table
    view = _view(codec.encode_chunk(events))
    assert view._stamped() is None
    assert view.times() == [_nanos(text) for text in times]


def test_the_simple_format_has_no_numbers(monkeypatch):
    from trailgrep.engine.chunk import reference

    times = [_stamp(s) for s in SECONDS[:40]]
    chunk = reference.decode_chunk(reference.encode_chunk(_events(times)))
    view = search._View(chunk, SimpleNamespace(uid=5, origins=None), "t")
    assert view._stamped() is None


def test_ends_that_do_not_fit_are_not_trusted(monkeypatch):
    """The factor comes from the smallest and the largest timestamp. Whatever the
    chunk says of them, the times are taken from the numbers only when the two fit."""
    times = [_stamp(s, ".250") for s in SECONDS]
    expected = [_nanos(text) for text in times]
    view = _view(codec.encode_chunk(_events(times)))
    numbers, low, high = view.chunk.stamps("_time")
    for wrong in ((numbers, low, (high[0], "not a time")),
                  (numbers, (low[0], _stamp(0, ".2501")), high),         # no whole factor
                  (numbers, high, low),                                  # the wrong way round
                  (numbers, low, (high[0], _stamp(1, day="2400-01-01")))):   # beyond 64 bits
        again = _view(codec.encode_chunk(_events(times)))
        monkeypatch.setattr(again.chunk, "stamps", lambda path, wrong=wrong: wrong)
        assert again._stamped() is None
        assert again.times() == expected
