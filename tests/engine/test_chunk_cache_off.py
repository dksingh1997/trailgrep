"""A process whose cache is off takes nothing out of the cache folder.

A cache with a limit of 0 is off: it keeps nothing and reads nothing. Its folder can be
full all the same, because several processes share one folder and the others have their
cache on: a search node, say, beside an ingest node started with
`TRAILGREP_CHUNK_CACHE_BYTES=0`. When that ingest node was short of disk for a batch, or
for a merge, it asked its cache for room (`writerlimits.disk_full`), and the limit of 0 was
taken for the size the folder may have: every part in it was removed, however little room
was missing, and the search node read all of it from the bucket again.

Room is also not taken out of a folder that is not this user's own, which is the folder
the cache refuses to write to.

The disk of these tests is made up, as in test_chunk_cache_room.py.
"""

import os
import shutil
import sys
import types

import pytest

from trailgrep.cluster import writerlimits
from trailgrep.engine.chunk import remote
from trailgrep.engine.chunk.remote import Cache

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_bucket import (BY_WHO, COUNT, NEWEST, Lake, clean_environment,  # noqa: E402,F401
                               events_of, filled, spent)
from test_chunk_cache_room import KB, Disk, Walks, disk, fill, parts  # noqa: E402,F401
from test_chunk_engine import compare, term  # noqa: E402


def shared_folder(disk, count=10):
    """`(folder, cache)`: a cache that is on and holds `count` parts of 50 KB, the first
    the oldest, on a disk of 1000 KB of which something else has taken 300 KB."""
    folder = os.path.join(disk.root, "cache")
    cache = Cache(folder, 10 << 20, reserve=0)
    assert None not in fill(cache, count)
    disk.other = 300 * KB
    return folder, cache


def files(folder):
    """`{path: size}` of everything below `folder`."""
    return dict((os.path.join(where, name), os.path.getsize(os.path.join(where, name)))
                for where, _, names in os.walk(folder) for name in names)


def test_a_cache_that_is_off_removes_nothing_when_it_is_asked_for_room(disk, monkeypatch):
    folder, cache = shared_folder(disk)
    assert 199 * KB < disk.free() < 200 * KB          # each part has four bytes in front
    off = Cache(folder, 0, reserve=0)                 # another process, its cache off
    walks = Walks(monkeypatch, folder)
    # The room is not there, and nothing in the folder is this process's to remove.
    assert off.release(450 * KB) is False
    assert parts(cache) == list(range(10)) and walks.count == 0
    assert off.release(201 * KB) is False             # ... however little is missing
    assert parts(cache) == list(range(10)) and walks.count == 0
    # What the disk has anyway it still says.
    assert off.release(150 * KB) is True
    # The cache that is on gives the room when it is the one asked, as before.
    assert cache.release(450 * KB) is True
    left = parts(cache)
    assert left and left[-1] == 9 and left == list(range(left[0], 10)) and left[0] > 0


def test_trimming_a_cache_that_is_off_removes_nothing(disk, monkeypatch):
    folder, cache = shared_folder(disk)
    off = Cache(folder, 0, reserve=0)
    walks = Walks(monkeypatch, folder)
    assert off.trim() == 0                            # it holds nothing
    assert off.trim(450 * KB) == 0
    assert parts(cache) == list(range(10)) and walks.count == 0
    assert cache.read("index", "segment0", "c0", 50 * KB) == bytes([0]) * (50 * KB)


def test_a_writer_whose_cache_is_off_leaves_the_cache_of_its_neighbour(disk, monkeypatch):
    """What `writerlimits.disk_full` does on an ingest node: the disk is full, it says so
    (the node waits), and the search node beside it keeps what it has read."""
    folder, cache = shared_folder(disk, count=13)     # 650 KB: 50 KB of the disk are free
    os.makedirs(os.path.join(disk.root, "state"))
    monkeypatch.setenv(writerlimits.MIN_FREE, str(300 * KB))
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: False)
    state = types.SimpleNamespace(root=os.path.join(disk.root, "state"))
    off = types.SimpleNamespace(bucket=types.SimpleNamespace(
        folder=None, cache=Cache(folder, 0, reserve=0)))
    assert writerlimits.disk_full(off, state, 100 * KB)
    assert parts(cache) == list(range(13))
    # The same for the merge it would start (`maintain.tidy` asks with the index).
    assert writerlimits.defer_merge(types.SimpleNamespace(bucket=off.bucket), 100 * KB, 4)
    assert parts(cache) == list(range(13))
    # A writer whose cache is on takes the room there, the oldest parts first.
    on = types.SimpleNamespace(bucket=types.SimpleNamespace(
        folder=None, cache=Cache(folder, 10 << 20, reserve=0)))
    assert not writerlimits.disk_full(on, state, 100 * KB)
    left = parts(cache)
    assert left and left[-1] == 12 and left == list(range(left[0], 13)) and left[0] > 0


def test_an_engine_without_a_cache_keeps_the_parts_another_engine_read(tmp_path, monkeypatch):
    """Two engines on one bucket and one cache folder, as two processes of a machine
    are: the one that writes has its cache off, the one that searches has it on."""
    lake = Lake(tmp_path, "folder")
    found = Disk(tmp_path / "disk", 0)
    os.makedirs(os.path.join(found.root, "state"))
    base = os.path.join(found.root, "cache")
    monkeypatch.setenv(remote.CACHE_FREE_VARIABLE, "0")
    fake, writer = filled(lake, events_of(600), (150, 150, 150, 150),
                          cache_dir=base, cache_bytes=0)
    reader = lake.engine(cache_dir=base, cache_bytes=8 << 30)
    assert writer.bucket.cache.directory == reader.bucket.cache.directory
    assert writer.bucket.cache.limit == 0 and reader.bucket.cache.limit == 8 << 30
    bodies = (BY_WHO, dict(COUNT, query=term("who", "user4")), NEWEST)
    for body in bodies:
        assert not compare(fake, reader, body)
    held = files(reader.bucket.cache.directory)
    assert len(held) > 4 and sum(held.values()) > 0
    # The disk of the cache has 100 KB left; the writer wants 300 KB and its batch.
    found.size = found.held() + 100 * KB
    monkeypatch.setattr(shutil, "disk_usage", found.usage)
    monkeypatch.setenv(writerlimits.MIN_FREE, str(300 * KB))
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: False)
    state = types.SimpleNamespace(root=os.path.join(found.root, "state"))
    assert writerlimits.disk_full(writer, state, 50 * KB)
    assert files(reader.bucket.cache.directory) == held
    # The reader still answers from what it kept: it asks the bucket for no part again.
    for body in bodies:
        _, cost = spent(reader, lambda: reader.search(["t"], body))
        assert cost["gets"] == 0 and cost["bytes_read"] == 0 and cost["cache_hits"] > 0, body


def test_a_process_with_its_cache_on_gets_room_from_a_folder_it_has_not_written_to(disk):
    """The folder is shared: a process that has kept no part itself yet is given room
    out of what the others kept, when the folder is this user's own."""
    folder, cache = shared_folder(disk)
    fresh = Cache(folder, 10 << 20, reserve=0)
    assert fresh.release(450 * KB) is True
    assert disk.free() >= 450 * KB
    left = parts(cache)
    assert left and left[-1] == 9 and left == list(range(left[0], 10)) and left[0] > 0


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="needs the users of a POSIX system")
@pytest.mark.parametrize("how", ["of another user", "others can write to it"])
def test_room_is_not_taken_from_a_folder_that_is_not_this_users_own(disk, monkeypatch, how):
    """The cache refuses to write to such a folder (`_prepare`); it does not empty it
    either. A process that runs as root could, whoever the parts belong to."""
    folder, cache = shared_folder(disk)
    try:
        if how == "of another user":
            owner = os.geteuid()
            monkeypatch.setattr(os, "geteuid", lambda: owner + 1)
        else:
            os.chmod(folder, 0o777)
        fresh = Cache(folder, 10 << 20, reserve=0)
        assert fresh.release(450 * KB) is False
        assert fresh.trim(450 * KB) == 0
        assert parts(cache) == list(range(10))
        with pytest.raises(remote.EngineError):       # and it keeps nothing there
            fresh.write("index", "segment99", "c0", b"x" * KB)
    finally:
        os.chmod(folder, 0o700)
    assert parts(cache) == list(range(10))
