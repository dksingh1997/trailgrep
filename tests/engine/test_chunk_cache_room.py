"""The cache of the chunk engine on a disk that is smaller than the cache may be.

A cache with a size of 8 GiB on a disk of a few hundred megabytes used to grow until
the disk was full and then stayed as it was: the parts in it were never replaced, and
an ingest node whose temporary files share that disk saw less free room than it wants
for a batch, said so, and never took work again. The cache now leaves room on its
disk, turns over on a small one, and gives room back when it is asked.

The disk of these tests is made up: `shutil.disk_usage` answers for the cache folder
with what a disk of a given size would have left.
"""

import errno
import os
import shutil
import sys
import time
import types

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import remote
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.remote import Cache

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_bucket import (BY_WHO, COUNT, NEWEST, Lake, clean_environment,  # noqa: E402,F401
                               events_of, filled)
from test_chunk_engine import compare, term  # noqa: E402

KB = 1 << 10


class Disk(object):
    """A disk of `size` bytes that holds the folder `root` and `other` bytes of
    something else. Everything outside `root` is on a disk with room to spare."""

    def __init__(self, root, size, other=0):
        self.root = os.path.abspath(str(root))
        self.size = size
        self.other = other
        self.asked = 0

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
        self.asked += 1
        free = self.free()
        return types.SimpleNamespace(total=self.size, used=self.size - free, free=free)


class Later(object):
    """The clock of `remote`, some seconds ahead of the real one."""

    def __init__(self, seconds):
        self.seconds = seconds

    def monotonic(self):
        return time.monotonic() + self.seconds

    def __getattr__(self, name):
        return getattr(time, name)


class Walks(object):
    """Counts how often a folder is walked."""

    def __init__(self, monkeypatch, folder):
        self.folder = folder
        self.count = 0
        real = os.walk

        def walk(top, *more, **named):
            self.count += str(top) == folder
            return real(top, *more, **named)

        monkeypatch.setattr(os, "walk", walk)


@pytest.fixture
def disk(tmp_path, monkeypatch):
    found = Disk(tmp_path / "disk", 1000 * KB)
    os.makedirs(found.root)
    monkeypatch.setattr(shutil, "disk_usage", found.usage)
    return found


def fill(cache, count, size=50 * KB, first=0):
    """Write `count` parts of `size` bytes, each used a minute after the one before."""
    paths = []
    for number in range(first, first + count):
        path = cache.write("index", "segment%d" % number, "c0", bytes([number % 251]) * size)
        if path is not None:
            os.utime(path, (1000000 + 60 * number, 1000000 + 60 * number))
        paths.append(path)
    return paths


def parts(cache):
    """The numbers of the segments the cache holds a part of."""
    folder = os.path.join(cache.directory, "index")
    return sorted(int(name[len("segment"):]) for name in os.listdir(folder)
                  if os.listdir(os.path.join(folder, name)))


def test_a_cache_larger_than_its_disk_leaves_the_reserve_free_and_turns_over(
        disk, monkeypatch):
    # The setting by its name and the cache as it always was made, so that this test
    # also runs on the code from before the reserve: there the cache fills the disk.
    reserve = 400 * KB
    monkeypatch.setenv("TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES", str(reserve))
    cache = Cache(os.path.join(disk.root, "cache"), 10 << 20)
    for number in range(40):
        written = fill(cache, 1, first=number)
        assert written[0] is not None, number         # a new part is always kept
        assert disk.free() >= reserve, number         # and the reserve never touched
    kept = parts(cache)
    # The newest are there, the oldest went, and what is there can be read.
    assert kept[-1] == 39 and kept[0] > 20 and kept == list(range(kept[0], 40))
    assert 300 * KB <= disk.held() <= 600 * KB
    assert cache.read("index", "segment39", "c0", 50 * KB) == bytes([39]) * (50 * KB)
    assert cache.read("index", "segment0", "c0", 50 * KB) is None


def test_the_parts_go_in_the_order_of_their_last_use(disk):
    cache = Cache(os.path.join(disk.root, "cache"), 10 << 20, reserve=500 * KB)
    paths = fill(cache, 9)                            # a tenth part takes it under the reserve
    assert None not in paths and parts(cache) == list(range(9))
    os.utime(paths[0], (2000000, 2000000))            # the first was read again later
    assert fill(cache, 1, first=9)[0] is not None
    kept = parts(cache)
    assert 0 in kept and 9 in kept and 1 not in kept and 2 not in kept
    assert kept == [0] + list(range(kept[1], 10))


def test_nothing_is_removed_when_the_cache_is_not_what_fills_the_disk(disk, monkeypatch):
    cache = Cache(os.path.join(disk.root, "cache"), 10 << 20, reserve=400 * KB)
    fill(cache, 2)
    disk.other = 850 * KB                             # something else took the disk
    walks = Walks(monkeypatch, cache.directory)
    assert fill(cache, 1, first=2) == [None]          # not kept: no error
    assert walks.count == 1
    assert parts(cache) == [0, 1]                     # and what it held is still there
    assert cache.read("index", "segment1", "c0", 50 * KB) is not None
    # It does not look again at once for room that it could not make.
    for number in range(3, 9):
        assert fill(cache, 1, first=number) == [None]
    assert walks.count == 1
    # The disk has room again: parts are kept as before, with no walk for room.
    disk.other = 0
    assert fill(cache, 1, first=9)[0] is not None
    assert parts(cache) == [0, 1, 9] and walks.count == 1


def test_it_looks_again_for_room_after_a_while(disk, monkeypatch):
    cache = Cache(os.path.join(disk.root, "cache"), 10 << 20, reserve=400 * KB)
    fill(cache, 6)
    disk.other = 900 * KB
    walks = Walks(monkeypatch, cache.directory)
    assert fill(cache, 1, first=6) == [None] and walks.count == 1
    disk.other = 500 * KB                             # room that its parts can make now
    assert fill(cache, 1, first=7) == [None]          # ... but it was told no a moment ago
    assert walks.count == 1 and parts(cache) == list(range(6))
    monkeypatch.setattr(remote, "time", Later(remote._ROOM_SECONDS + 1))
    assert fill(cache, 1, first=8)[0] is not None
    assert disk.free() >= 400 * KB and 8 in parts(cache) and 0 not in parts(cache)


def test_no_reserve_lets_the_cache_fill_the_disk_and_a_full_disk_turns_it_over(
        disk, monkeypatch):
    cache = Cache(os.path.join(disk.root, "cache"), 10 << 20, reserve=0)
    assert cache.reserve == 0
    refused = []
    real = os.replace

    def replace(source, target):
        if disk.size - disk.other - disk.held() < 0:  # the disk had no room for it
            refused.append(target)
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(source, target)

    monkeypatch.setattr(os, "replace", replace)
    asked = disk.asked
    fill(cache, 19)
    assert disk.asked == asked and not refused        # the disk is not even asked
    assert disk.free() < 50 * KB
    for number in range(19, 30):
        assert fill(cache, 1, first=number)[0] is not None, number
    assert refused and 29 in parts(cache) and 0 not in parts(cache)
    assert not [name for where, _, names in os.walk(cache.directory) for name in names
                if name.endswith(".tmp")]
    # A disk that says no for another reason than room is not answered with removals.
    kept = parts(cache)
    monkeypatch.setattr(os, "replace", lambda source, target: (_ for _ in ()).throw(
        OSError(errno.EACCES, "Permission denied")))
    assert fill(cache, 1, first=30) == [None]
    assert parts(cache) == kept


def test_the_cache_gives_room_back_when_it_is_asked(disk):
    cache = Cache(os.path.join(disk.root, "cache"), 10 << 20, reserve=0)
    fill(cache, 10)                                   # 500 KB of a disk of 1000 KB
    disk.other = 300 * KB
    assert disk.free() < 200 * KB
    assert cache.release(150 * KB) is True            # it has that: nothing goes
    assert parts(cache) == list(range(10))
    assert cache.release(450 * KB) is True
    assert disk.free() >= 450 * KB
    kept = parts(cache)
    assert kept and kept[-1] == 9 and kept == list(range(kept[0], 10))
    # More than all of it would make: it says so and keeps what it holds.
    assert cache.release(2000 * KB) is False
    assert parts(cache) == kept
    # A folder that is not there yet has nothing to give, and that is no error.
    assert Cache(os.path.join(disk.root, "none"), 10 << 20).release(5000 * KB) is False
    assert Cache(os.path.join(disk.root, "none"), 10 << 20).release(100 * KB) is True


def test_a_limit_and_a_small_disk_are_both_kept(disk):
    cache = Cache(os.path.join(disk.root, "cache"), 300 * KB, reserve=200 * KB)
    for number in range(30):
        assert fill(cache, 1, first=number)[0] is not None
        assert disk.held() <= 300 * KB + 4 * 31 and disk.free() >= 200 * KB
    disk.other = 600 * KB                             # the disk is the smaller of the two now
    for number in range(30, 50):
        assert fill(cache, 1, first=number)[0] is not None
        assert disk.free() >= 200 * KB
    assert disk.held() <= 200 * KB + 4 * 31
    assert cache.trim() == disk.held()


def test_the_reserve_is_read_from_the_settings(tmp_path, monkeypatch):
    folder = str(tmp_path / "cache")
    monkeypatch.delenv(remote.CACHE_FREE_VARIABLE, raising=False)
    assert Cache(folder, 1 << 20).reserve == remote.DEFAULT_CACHE_FREE == 256 << 20
    assert Cache(folder, 1 << 20, reserve="64MB").reserve == 64 << 20
    assert Cache(folder, 1 << 20, reserve=0).reserve == 0
    monkeypatch.setenv(remote.CACHE_FREE_VARIABLE, "1GiB")
    assert Cache(folder, 1 << 20).reserve == 1 << 30
    assert Cache(folder, 1 << 20, reserve=12345).reserve == 12345
    lake = str(tmp_path / "lake")
    os.makedirs(lake)
    assert ChunkEngine(lake, as_bucket=True).bucket.cache.reserve == 1 << 30
    monkeypatch.setenv(remote.CACHE_FREE_VARIABLE, "0")
    assert ChunkEngine(lake, as_bucket=True).bucket.cache.reserve == 0
    monkeypatch.setenv(remote.CACHE_FREE_VARIABLE, "plenty")
    with pytest.raises(EngineError) as caught:
        ChunkEngine(lake, as_bucket=True)
    assert remote.CACHE_FREE_VARIABLE in str(caught.value)


def test_an_engine_on_a_small_disk_answers_as_one_with_room(tmp_path, monkeypatch):
    """Searches of an index in a bucket give the same with a cache that has to make
    room all the time, with one that can keep nothing, and with one that has room."""
    lake = Lake(tmp_path, "folder")
    fake, writer = filled(lake, events_of(600), (150, 150, 150, 150))
    total = writer.storage("t")["total"]
    bodies = (BY_WHO, dict(COUNT, query=term("who", "user4")), NEWEST, BY_WHO)
    for name, size, reserve in (("tight", total // 2, total // 4),
                                ("none", total // 8, total // 4),
                                ("whole", 50 * total, total)):
        found = Disk(tmp_path / name, size)
        os.makedirs(found.root)
        monkeypatch.setattr(shutil, "disk_usage", found.usage)
        monkeypatch.setenv(remote.CACHE_FREE_VARIABLE, str(reserve))
        reader = lake.engine(cache_dir=found.root, cache_bytes=8 << 30)
        assert reader.bucket.cache.reserve == reserve
        assert reader.bucket.cache.directory.startswith(found.root + os.sep)
        for body in bodies:
            assert not compare(fake, reader, body), name
            assert found.free() >= min(reserve, size), name
        if name == "none":
            assert found.held() == 0
        else:
            assert found.held() > 0
        if name == "whole":
            assert found.held() > total // 4
