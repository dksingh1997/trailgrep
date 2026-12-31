"""An ingest node on a disk that the engine's cache has filled.

A writer does not take a batch while a disk it needs has less free than its reserve
and the batch (`writerlimits.disk_full`). The engine keeps every segment it wrote in
its cache, which is on that disk and may be far larger than it. Nothing gave that room
back, so on a small disk a writer said it was not ready and stayed so for good. The
cache holds copies of what is in the bucket: it is now asked for room first.

The disk of these tests is made up: `shutil.disk_usage` answers for a folder with what
a disk of a given size would have left.
"""

import os
import shutil
import types

from trailgrep.cluster import writerlimits
from trailgrep.engine.chunk import remote

KB = 1 << 10
#: Written out so that this file also runs on the code as it was before the cache had
#: a setting for the room it leaves.
CACHE_FREE = "TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES"


class Disk(object):
    """A disk of `size` bytes that holds the folder `root` and `other` bytes of
    something else. Everything outside `root` is on a disk with room to spare."""

    def __init__(self, root, size, other=0):
        self.root = os.path.abspath(str(root))
        self.size = size
        self.other = other

    def held(self):
        return sum(os.path.getsize(os.path.join(where, name))
                   for where, _, names in os.walk(self.root) for name in names)

    def free(self):
        return max(0, self.size - self.other - self.held())

    def usage(self, path):
        path = os.path.abspath(str(path))
        if path != self.root and not path.startswith(self.root + os.sep):
            return types.SimpleNamespace(total=1 << 50, used=0, free=1 << 50)
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        free = self.free()
        return types.SimpleNamespace(total=self.size, used=self.size - free, free=free)


def writer_on(tmp_path, monkeypatch, parts, reserve=300 * KB, cache_reserve=0):
    """`(disk, cache, engine, state)`: a disk of 1000 KB with the state of a writer and
    the cache of its engine, which holds `parts` parts of 50 KB, the first the oldest."""
    disk = Disk(tmp_path / "disk", 1000 * KB)
    os.makedirs(os.path.join(disk.root, "state"))
    monkeypatch.setenv(writerlimits.MIN_FREE, str(reserve))
    monkeypatch.setenv(CACHE_FREE, str(cache_reserve))
    monkeypatch.setattr(writerlimits.telemetry, "pressure", lambda: False)
    cache = remote.Cache(os.path.join(disk.root, "cache"), 8 << 30)
    for number in range(parts):
        path = cache.write("index", "segment%d" % number, "c0", bytes([number]) * (50 * KB))
        os.utime(path, (1000000 + 60 * number, 1000000 + 60 * number))
    monkeypatch.setattr(shutil, "disk_usage", disk.usage)
    engine = types.SimpleNamespace(bucket=types.SimpleNamespace(folder=None, cache=cache))
    state = types.SimpleNamespace(root=os.path.join(disk.root, "state"))
    return disk, cache, engine, state


def kept(cache):
    folder = os.path.join(cache.directory, "index")
    return sorted(int(name[len("segment"):]) for name in os.listdir(folder)
                  if os.listdir(os.path.join(folder, name)))


def test_a_writer_short_of_disk_takes_the_room_from_the_cache(tmp_path, monkeypatch):
    disk, cache, engine, state = writer_on(tmp_path, monkeypatch, parts=14)
    batch = 100 * KB
    assert disk.free() < 300 * KB + batch               # the cache left too little
    # It is not full: the cache gives the room, its oldest parts first.
    assert not writerlimits.disk_full(engine, state, batch)
    assert disk.free() >= 300 * KB + batch
    left = kept(cache)
    assert left and left[-1] == 13 and left == list(range(left[0], 14)) and left[0] > 0
    # And it stays so batch after batch, while the engine keeps what it writes.
    for number in range(14, 60):
        assert not writerlimits.disk_full(engine, state, batch), number
        assert cache.write("index", "segment%d" % number, "c0", b"x" * (50 * KB)) is not None
    assert not writerlimits.disk_full(engine, state, batch)
    assert disk.free() >= 300 * KB + batch


def test_a_merge_takes_the_room_it_reads_from_the_cache(tmp_path, monkeypatch):
    disk, cache, engine, state = writer_on(tmp_path, monkeypatch, parts=14)
    folder = types.SimpleNamespace(bucket=engine.bucket)   # what `maintain.tidy` passes
    assert not writerlimits.defer_merge(folder, 350 * KB, 4)
    assert disk.free() >= 300 * KB + 350 * KB and kept(cache)[-1] == 13
    # A merge that all of the cache would not make room for waits, and costs it nothing.
    left = kept(cache)
    assert writerlimits.defer_merge(folder, 5000 * KB, 4)
    assert kept(cache) == left


def test_a_disk_that_something_else_filled_is_full_and_the_cache_is_kept(tmp_path, monkeypatch):
    disk, cache, engine, state = writer_on(tmp_path, monkeypatch, parts=4)
    disk.other = 700 * KB
    assert writerlimits.disk_full(engine, state, 100 * KB)
    assert kept(cache) == [0, 1, 2, 3]
    disk.other = 0
    assert not writerlimits.disk_full(engine, state, 100 * KB)
    assert kept(cache) == [0, 1, 2, 3]


def test_a_cache_that_cannot_be_asked_changes_nothing(tmp_path, monkeypatch):
    disk, cache, engine, state = writer_on(tmp_path, monkeypatch, parts=14)

    def broken(wanted):
        raise OSError("the cache folder is gone")

    monkeypatch.setattr(cache, "release", broken, raising=False)
    assert writerlimits.disk_full(engine, state, 100 * KB)
    # A destination without a bucket, as an index in a folder is, is looked at as before.
    folder = types.SimpleNamespace(path=os.path.join(disk.root, "state"))
    assert writerlimits.disk_full(folder, state, 100 * KB)
    assert kept(cache) == list(range(14))
