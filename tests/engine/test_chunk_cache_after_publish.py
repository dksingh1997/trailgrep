"""The cache of a writer never makes a call that stored its events say it failed.

An index in a bucket keeps the parts of the segments it writes in a folder on the
local disk. The segment went into the bucket first, was published, and then its parts
were written to that folder. A folder the cache refuses (it belongs to another user,
or others can write to it) was refused there, after the publication: `ingest` raised
with no event counted as settled, its caller sent the events again, and every call
stored them once more.

The folder is asked before anything is stored now (`Cache.check`), and once a segment
is in the bucket nothing the cache does fails the call (`IndexBucket._keep`).
"""

import errno
import logging
import os
import sys

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import maintain, remote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_bucket import (COUNT, KINDS, Lake, clean_environment,  # noqa: E402,F401
                               events_of)

LOGGER = "trailgrep.engine.chunk.remote"
needs_modes = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0,
                                 reason="needs file modes that bind this user")


@pytest.fixture(params=KINDS)
def lake(request, tmp_path):
    return Lake(tmp_path, request.param)


def total(engine):
    return engine.search(["t"], COUNT)["hits"]["total"]["value"]


def ids(engine):
    found = engine.search(["t"], {"size": 1000, "query": {"match_all": {}}})
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def said(caplog):
    return [record.getMessage() for record in caplog.records if record.name == LOGGER]


def open_to_all(lake, tmp_path):
    """An engine whose cache folder others can write to, with the index `t`."""
    shared = tmp_path / "shared"
    shared.mkdir()
    engine = lake.engine(cache_dir=str(shared))
    os.makedirs(engine.bucket.cache.directory)
    os.chmod(engine.bucket.cache.directory, 0o777)
    engine.create_index("t")
    return engine


# ------------------------------------------------------------- before anything is stored


@needs_modes
def test_a_refused_cache_folder_is_refused_before_anything_is_stored(lake, tmp_path):
    engine = open_to_all(lake, tmp_path)
    for _ in range(3):                   # the call, and its caller sending it again
        with pytest.raises(EngineError) as caught:
            engine.ingest("t", events_of(5))
        assert remote.CACHE_DIR_VARIABLE in str(caught.value)
        # What the error says is true: none of the events is stored.
        assert (caught.value.accepted, caught.value.rejected) == (0, 0)
        assert not getattr(caught.value, "unknown", False)
        assert lake.segments() == []
    assert total(lake.engine()) == 0
    # With the folder put right the same events go in, once.
    os.chmod(engine.bucket.cache.directory, 0o700)
    assert engine.ingest("t", events_of(5)) == {"ingested": 5, "rejected": 0}
    assert ids(lake.engine()) == ["e%05d" % number for number in range(5)]


@needs_modes
def test_a_merge_does_not_store_its_segment_for_a_cache_folder_that_is_refused(tmp_path):
    lake = Lake(tmp_path, "folder")
    engine = lake.engine(chunk_rows=1000)
    engine.create_index("t")
    for number in range(maintain.COMPACT_AT - 1):
        engine.ingest("t", events_of(5, start=number * 5))
    before = lake.segments()
    folder = engine._folder("t")
    cache = engine.bucket.cache
    os.chmod(cache.directory, 0o777)
    cache._ready = False                 # as a process that starts on that folder
    try:
        with pytest.raises(EngineError):
            folder.write("0000000000000-000000000000", [], b"", {}, replaces=[])
        assert lake.segments() == before
    finally:
        os.chmod(cache.directory, 0o700)


def test_a_cache_that_is_off_is_not_asked(lake, tmp_path, monkeypatch):
    engine = lake.engine(cache_bytes=0)
    engine.create_index("t")

    def never(*args, **kwargs):
        raise AssertionError("a cache that is off looked at its folder")

    monkeypatch.setattr(engine.bucket.cache, "_prepare", never)
    assert engine.ingest("t", events_of(5)) == {"ingested": 5, "rejected": 0}
    assert total(lake.engine()) == 5


@needs_modes
def test_a_cache_folder_that_cannot_be_written_stops_no_call(lake, tmp_path):
    """Nothing is kept, and that is no error: the parts are read from the bucket."""
    engine = lake.engine()
    engine.create_index("t")
    folder = engine.bucket.cache.directory
    os.chmod(folder, 0o500)
    try:
        assert engine.ingest("t", events_of(5)) == {"ingested": 5, "rejected": 0}
        assert not os.path.exists(os.path.join(folder, engine._folder("t").group))
        assert total(engine) == 5 and total(lake.engine()) == 5
        assert engine.ingest("t", events_of(5, start=5)) == {"ingested": 5, "rejected": 0}
        assert ids(lake.engine()) == ["e%05d" % number for number in range(10)]
    finally:
        os.chmod(folder, 0o700)


# ------------------------------------------------------------- after the segment is stored


FAULTS = {
    "refused": lambda: EngineError("chunk engine: the cache folder belongs to another user"),
    "no room": lambda: OSError(errno.ENOSPC, "No space left on device"),
    "odd": lambda: RuntimeError("the cache did something nobody expected"),
}


@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_a_cache_that_fails_after_the_segment_is_stored_does_not_fail_the_call(
        lake, fault, monkeypatch, caplog):
    engine = lake.engine()
    engine.create_index("t")
    cache = engine.bucket.cache
    real = cache.write
    calls = []

    def broken(*args, **kwargs):
        calls.append(args[1:3])
        raise FAULTS[fault]()

    monkeypatch.setattr(cache, "write", broken)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert engine.ingest("t", events_of(5)) == {"ingested": 5, "rejected": 0}
        assert calls, "the segment's parts were offered to the cache"
        assert len(lake.segments()) == 1
        # The events are there for the engine that wrote them and for any other.
        assert total(lake.engine()) == 5
        # A second call that fails the same way is stored once as well, and the
        # failure, which stays, is said once.
        assert engine.ingest("t", events_of(5, start=5)) == {"ingested": 5, "rejected": 0}
        assert ids(lake.engine()) == ["e%05d" % number for number in range(10)]
        lines = said(caplog)
        assert len(lines) == 1 and "stored and published" in lines[0]
        # When the cache works again that is said, and the parts are kept.
        monkeypatch.setattr(cache, "write", real)
        assert engine.ingest("t", events_of(5, start=10)) == {"ingested": 5, "rejected": 0}
        assert len(said(caplog)) == 2 and "again" in said(caplog)[1]
    assert total(lake.engine()) == 15
    newest = lake.segments()[-1]
    name = os.path.basename(newest)[:-len(remote.SUFFIX)]
    assert cache.has(engine._folder("t").group, name, "footer")


def test_a_failure_of_another_kind_is_said_again(tmp_path, monkeypatch, caplog):
    lake = Lake(tmp_path, "folder")
    engine = lake.engine()
    engine.create_index("t")
    kinds = iter(["no room", "no room", "odd", "odd", "no room"])

    def broken(*args, **kwargs):
        raise FAULTS[kind[0]]()

    monkeypatch.setattr(engine.bucket.cache, "write", broken)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        for number, name in enumerate(kinds):
            kind = [name]
            engine.ingest("t", events_of(2, start=number * 2))
    assert len(said(caplog)) == 3
    assert total(lake.engine()) == 10


def test_what_the_cache_failed_with_is_logged_without_a_credential(tmp_path, monkeypatch,
                                                                    caplog):
    lake = Lake(tmp_path, "folder")
    engine = lake.engine()
    engine.create_index("t")

    def broken(*args, **kwargs):
        raise OSError("cannot write, token=tgk_abcdefgh12345678")

    monkeypatch.setattr(engine.bucket.cache, "write", broken)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        engine.ingest("t", events_of(2))
    line, = said(caplog)
    assert "tgk_abcdefgh12345678" not in line and "[hidden]" in line


def test_an_interrupt_is_not_taken_for_a_failure_of_the_cache(tmp_path, monkeypatch):
    """Only what the cache fails with ends in `_keep`. A process that is told to stop
    is told so."""
    lake = Lake(tmp_path, "folder")
    engine = lake.engine()
    engine.create_index("t")

    def stopped(*args, **kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(engine.bucket.cache, "write", stopped)
    with pytest.raises(KeyboardInterrupt):
        engine.ingest("t", events_of(2))


def test_a_merge_whose_parts_cannot_be_kept_loses_and_doubles_nothing(lake, monkeypatch):
    engine = lake.engine(chunk_rows=1000)
    engine.create_index("t")
    for number in range(maintain.COMPACT_AT - 1):
        assert engine.ingest("t", events_of(5, start=number * 5)) \
            == {"ingested": 5, "rejected": 0}
    assert len(engine._folder("t").live()) == maintain.COMPACT_AT - 1
    # The cache fails for the parts of every segment this process writes from here on,
    # the merged one included, and works for what it reads.
    cache = engine.bucket.cache
    keeping, real_write, real_keep = [], remote.IndexBucket.write, cache.write
    refused = []

    def write(self, *args, **kwargs):
        keeping.append(True)
        try:
            return real_write(self, *args, **kwargs)
        finally:
            keeping.pop()

    def broken(*args, **kwargs):
        if keeping:
            refused.append(args[1])
            raise OSError(errno.EIO, "Input/output error")
        return real_keep(*args, **kwargs)

    monkeypatch.setattr(remote.IndexBucket, "write", write)
    monkeypatch.setattr(cache, "write", broken)
    last = (maintain.COMPACT_AT - 1) * 5
    assert engine.ingest("t", events_of(5, start=last)) == {"ingested": 5, "rejected": 0}
    # The merge was made although nothing of it could be kept on this machine.
    assert len(set(refused)) == 2, "the new segment and the merged one"
    assert len(engine._folder("t").live()) == 1
    wanted = ["e%05d" % number for number in range(last + 5)]
    assert ids(engine) == wanted
    assert ids(lake.engine()) == wanted
