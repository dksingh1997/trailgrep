"""Merges that nobody asked for are sized by the memory of the node.

A merge holds the chunks it copies and sorts the words of what it writes in memory:
about five times the bytes it reads. An ingest node with a small memory limit, where
many segments had gathered while the lock of the index was taken, started one merge of
all of them, was killed for its memory in the middle, and left the lock taken until
its lease ran out; by then more segments had gathered. With a limit of 1.5 GiB three
of six writers lost a worker that way in an ingest of 24 GB, and 912 segments were
left where 29 are with room.

The memory of the node is made up here (`writerlimits.merge_room`).
"""

import os
import sys
import time

import pytest

from trailgrep.cluster import telemetry, writerlimits
from trailgrep.engine.chunk import maintain

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_parts import (check_token_index, formats, ids_of, new_folder,  # noqa: E402,F401
                              plain_events, segment_files, write)


def gathered(tmp_path, formats, count=24, rows=3):
    """`(folder, events)`: an index of `count` small segments of one tier."""
    folder = new_folder(tmp_path, formats)
    events = plain_events(count * rows)
    for at in range(0, len(events), rows):
        write(folder, events[at:at + rows])
        time.sleep(0.002)   # the names of segments sort by the millisecond they were made
    assert len(folder.live()) == count and maintain.wants_merge(folder.live())
    return folder, events


def merges(monkeypatch):
    """The groups `maintain._merge` is given from now on, as lists of segment sizes."""
    seen = []
    real = maintain._merge

    def merge(folder, group):
        seen.append([segment.size for segment in group])
        return real(folder, group)

    monkeypatch.setattr(maintain, "_merge", merge)
    return seen


def test_a_merge_reads_no_more_than_the_node_has_room_for(tmp_path, formats, monkeypatch):
    folder, events = gathered(tmp_path, formats)
    sizes = [segment.size for segment in folder.live()]
    room = sum(sizes) // 4 + max(sizes)             # a quarter of what gathered, about
    # `raising=False`: on the code from before merges were sized, this test then fails
    # on what that code did, one merge of everything, and not on a missing name.
    monkeypatch.setattr(writerlimits, "merge_room", lambda: room, raising=False)
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: False)
    seen = merges(monkeypatch)
    done = maintain.compact(folder)
    assert done == len(seen) >= 3, "several merges, where there was one of everything"
    assert all(len(group) > 1 and sum(group) <= room for group in seen), seen
    assert sum(len(group) for group in seen) == len(sizes), "every segment was merged once"
    assert len(folder.live()) == done
    # Nothing is lost by merging in pieces.
    assert sorted(ids_of(folder)) == sorted(event["_id"] for event in events)
    assert check_token_index(folder, events) == len(events)
    # What was written is merged again only when that fits: it does not, so it stays.
    assert maintain.compact(folder) == 0 and len(folder.live()) == done


def test_with_room_for_everything_the_merge_is_the_one_it_always_was(
        tmp_path, formats, monkeypatch):
    folder, events = gathered(tmp_path, formats)
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: False)
    seen = merges(monkeypatch)
    for room in (None, 1 << 40):
        monkeypatch.setattr(writerlimits, "merge_room", lambda: room)
        if room is None:
            assert maintain.compact(folder) == 1 and len(seen[0]) == 24
            assert len(folder.live()) == 1
        else:
            assert maintain.compact(folder) == 0
    assert sorted(ids_of(folder)) == sorted(event["_id"] for event in events)


def test_no_merge_is_started_when_no_two_segments_fit(tmp_path, formats, monkeypatch):
    folder, events = gathered(tmp_path, formats, count=10)
    before = segment_files(folder)
    counted = []
    monkeypatch.setattr(writerlimits.telemetry, "inc", lambda name, *more: counted.append(name))
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: False)
    seen = merges(monkeypatch)
    for room in (0, min(segment.size for segment in folder.live())):
        monkeypatch.setattr(writerlimits, "merge_room", lambda: room)
        assert maintain.compact(folder) == 0
    assert not seen and segment_files(folder) == before
    assert counted == ["writer_merges_deferred_total"] * 2      # it says that one waits
    # A merge that is asked for is made whatever the room: the one who asks decides.
    assert maintain.compact(folder, force=True) == 1 and len(seen) == 1 and len(seen[0]) == 10
    assert sorted(ids_of(folder)) == sorted(event["_id"] for event in events)


def test_the_many_segments_that_override_pressure_do_not_override_the_room(
        tmp_path, formats, monkeypatch):
    folder, events = gathered(tmp_path, formats, count=12)
    monkeypatch.setenv("TRAILGREP_MERGE_FORCE_SEGMENTS", "4")
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: True)
    monkeypatch.setattr(writerlimits, "disk_full", lambda *args: False)
    seen = merges(monkeypatch)
    monkeypatch.setattr(writerlimits, "merge_room", lambda: 0)
    assert maintain.compact(folder) == 0 and not seen
    monkeypatch.setattr(writerlimits, "merge_room", lambda: 1 << 40)
    assert maintain.compact(folder) == 1 and len(seen[0]) == 12


class Memory(object):
    """What the node says of its memory: `(used, limit, of that easily given back)`."""

    def __init__(self, monkeypatch, used, limit, passive=0):
        self.answer = (used, limit, passive)
        monkeypatch.setattr(telemetry, "_group", lambda: "/sys/fs/cgroup")
        monkeypatch.setattr(telemetry, "_memory", lambda group: self.answer)


def test_the_room_is_what_is_left_under_the_pressure_mark_by_the_factor(monkeypatch):
    monkeypatch.delenv(writerlimits.MERGE_MEMORY, raising=False)
    monkeypatch.delenv("TRAILGREP_MERGE_FORCE_SEGMENTS", raising=False)
    monkeypatch.setattr(writerlimits.telemetry, "pressure", telemetry._Pressure())
    monkeypatch.setattr(writerlimits, "disk_full", lambda *args: False)
    counted = []
    monkeypatch.setattr(writerlimits.telemetry, "inc", lambda name, *more: counted.append(name))
    mib = 1 << 20
    memory = Memory(monkeypatch, 550 * mib, 1536 * mib)
    assert writerlimits.merge_factor() == 6
    share = telemetry._Pressure().memory
    assert share == 0.9
    assert writerlimits.merge_room() == (int(1536 * mib * share) - 550 * mib) // 6
    # The merge of everything that gathers behind a taken lock does not fit, the usual
    # one of eight segments of a tier does.
    assert writerlimits.defer_merge(None, 210 * mib, 300) and counted
    assert not writerlimits.defer_merge(None, 116 * mib, 300)
    # File pages that are given back at once are not counted as used.
    memory.answer = (1500 * mib, 1536 * mib, 950 * mib)
    assert writerlimits.merge_room() == (int(1536 * mib * share) - 550 * mib) // 6
    # Over the mark there is room for nothing; no limit bounds nothing.
    memory.answer = (1500 * mib, 1536 * mib, 0)
    assert writerlimits.merge_room() == 0
    assert writerlimits.defer_merge(None, 1, 300)
    memory.answer = (1500 * mib, 0, 0)
    assert writerlimits.merge_room() is None
    assert not writerlimits.defer_merge(None, 1 << 40, 300)
    # The factor is a setting; 0 sizes no merge by memory.
    memory.answer = (550 * mib, 1536 * mib, 0)
    monkeypatch.setenv(writerlimits.MERGE_MEMORY, "3")
    assert writerlimits.merge_room() == (int(1536 * mib * share) - 550 * mib) // 3
    monkeypatch.setenv(writerlimits.MERGE_MEMORY, "0")
    assert writerlimits.merge_room() is None
    for bad in ("-1", "1025", "many"):
        monkeypatch.setenv(writerlimits.MERGE_MEMORY, bad)
        with pytest.raises(ValueError, match=writerlimits.MERGE_MEMORY):
            writerlimits.merge_room()


MERGE_SETTINGS = [(writerlimits.MERGE_MEMORY, "abc"), (writerlimits.MERGE_MEMORY, "-1"),
                  (writerlimits.MERGE_MEMORY, "1025"), (writerlimits.MERGE_FORCE, "abc"),
                  (writerlimits.MERGE_FORCE, "1"), (writerlimits.MIN_FREE, "abc")]


@pytest.mark.parametrize("variable,value", MERGE_SETTINGS)
def test_an_engine_is_not_made_with_a_malformed_merge_setting(tmp_path, monkeypatch, variable, value):
    """A merge reads these when it starts. Left to the merge, the eighth ingest call of
    a server raised a bare `ValueError`, after its batch was stored."""
    from trailgrep.engine import EngineError
    from trailgrep.engine.chunk.engine import ChunkEngine

    monkeypatch.setenv(variable, value)
    with pytest.raises(EngineError, match=variable):
        ChunkEngine(str(tmp_path / "indexes"))
    assert not (tmp_path / "indexes").exists() or not os.listdir(str(tmp_path / "indexes"))


@pytest.mark.parametrize("variable,value", [(writerlimits.MERGE_MEMORY, "0"),
                                            (writerlimits.MERGE_MEMORY, " 12 "),
                                            (writerlimits.MERGE_FORCE, "2"),
                                            (writerlimits.MIN_FREE, "0")])
def test_an_engine_is_made_with_a_merge_setting_at_its_bounds(tmp_path, monkeypatch, variable, value):
    from trailgrep.engine.chunk.engine import ChunkEngine

    monkeypatch.setenv(variable, value)
    assert ChunkEngine(str(tmp_path / "indexes")).root


def test_every_setting_a_merge_reads_is_read_by_the_check(monkeypatch):
    """The check and the merge read the same settings: one the merge reads and the
    check does not would be refused only by the merge again."""
    read = []
    real = writerlimits._number

    def number(name, *rest):
        read.append(name)
        return real(name, *rest)

    monkeypatch.setattr(writerlimits, "_number", number)
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: False)
    writerlimits.check_merge_settings()
    checked, read[:] = set(read), []
    writerlimits.merge_room()
    writerlimits.defer_merge(None, 1, 0)
    assert set(read) and set(read) <= checked
