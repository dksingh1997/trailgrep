"""The folder of an index that was deleted and created again, where it is listed late.

An index in a folder is deleted by removing its folder, and created again by making
a folder of the same name. On a shared folder (a shared folder of Docker Desktop did
it in a run that made an index again six times, to one of the four searches that
came next) the listing of the new folder answered "no such file or directory", while
the settings of the index inside that folder could be read by their name a moment
before. The search took the answer at its word and failed with "index not found",
for an index that was there.

The settings of an index cannot be there without its folder. So when the folder is
said not to be there, and the settings answer or a listing shows the folder, it is
listed again: first as often as the settings of an index are asked for, and then
after the same pauses and for as long as a writer looks for the reservation of its
receipt. An index that is not there has no settings either, and is told so without
a wait, as before.
"""

import errno
import os
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.engine import ChunkEngine


#: Longer than any test here may take: a look that waited this long would show.
LONG_WAIT = 30.0
#: What a call that does not wait stays well under.
NO_WAIT = 5.0
#: A wait that a test can sit through.
SHORT_WAIT = 0.2


def engine_at(root):
    return ChunkEngine(str(root / "data"), scan_workers=0)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": str(number), "n": number}


def ids(reader):
    found = reader.search(["t"], {"size": 100, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    assert found["hits"]["total"]["value"] == len(found["hits"]["hits"])
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def made_again(root):
    """An index that held events, was deleted, and was created again under its name."""
    engine = engine_at(root)
    engine.create_index("t")
    engine.ingest("t", [event(1), event(2)])
    engine.delete_index("t")
    engine.create_index("t")
    return engine


def unlisted(monkeypatch, engine, looks, error=None):
    """Make the folder of the index answer "no such file or directory" the first
    `looks` times it is listed, as a shared folder does for a moment after the folder
    was made again; `looks` None: every time. Returns one item for each time."""
    folder = os.path.realpath(engine._folder("t", must_exist=False).path)
    real = os.listdir
    asked = []

    def listed(path="."):
        if os.path.realpath(str(path)) != folder or (looks is not None and len(asked) >= looks):
            return real(path)
        asked.append(path)
        raise error or FileNotFoundError(errno.ENOENT, "No such file or directory", str(path))

    monkeypatch.setattr(os, "listdir", listed)
    return asked


def no_pause(monkeypatch):
    def sleep(seconds):
        raise AssertionError("nothing is waited for here")

    monkeypatch.setattr(time, "sleep", sleep)


@pytest.mark.parametrize("looks", [1, 2, 6])
def test_a_search_of_an_index_that_was_made_again_finds_its_folder(tmp_path, monkeypatch,
                                                                   looks):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    engine = made_again(tmp_path)
    engine.ingest("t", [event(3)])
    asked = unlisted(monkeypatch, engine, looks)
    started = time.monotonic()
    assert ids(engine) == ["3"]
    assert time.monotonic() - started < NO_WAIT
    assert len(asked) == looks
    assert ids(engine_at(tmp_path)) == ["3"]


def test_a_writer_of_an_index_that_was_made_again_stores_its_events(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    engine = made_again(tmp_path)
    asked = unlisted(monkeypatch, engine, 2)
    answer = engine.ingest("t", [event(3)])
    assert answer["ingested"] == 1 and not answer["rejected"]
    assert len(asked) == 2
    assert ids(engine) == ["3"] and ids(engine_at(tmp_path)) == ["3"]


def test_an_index_that_is_not_there_is_told_so_at_once(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    engine = engine_at(tmp_path)
    engine.create_index("other")
    folder = engine._folder("t", must_exist=False)
    no_pause(monkeypatch)
    for look in (folder._entries, folder._listed, folder.survey):
        with pytest.raises(EngineError, match="not found") as caught:
            look()
        assert caught.value.status == 404
    with pytest.raises(EngineError, match="not found") as caught:
        engine.search(["t"], {"query": {"match_all": {}}})
    assert caught.value.status == 404


def test_an_index_that_was_deleted_is_not_waited_for(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    engine = engine_at(tmp_path)
    engine.create_index("t")
    engine.ingest("t", [event(1)])
    folder = engine._folder("t")
    engine_at(tmp_path).delete_index("t")
    no_pause(monkeypatch)
    with pytest.raises(EngineError, match="not found") as caught:
        folder._entries()
    assert caught.value.status == 404
    with pytest.raises(EngineError) as caught:
        ids(engine)
    assert caught.value.status == 404


def test_a_folder_that_stays_unlisted_is_an_error_and_not_a_missing_index(tmp_path,
                                                                         monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", SHORT_WAIT, raising=False)
    engine = made_again(tmp_path)
    engine.ingest("t", [event(3)])
    asked = unlisted(monkeypatch, engine, None)
    started = time.monotonic()
    with pytest.raises(EngineError, match="cannot list the index") as caught:
        ids(engine)
    assert SHORT_WAIT <= time.monotonic() - started < NO_WAIT
    assert caught.value.status != 404 and "not found" not in str(caught.value)
    assert len(asked) > 2
    monkeypatch.undo()
    assert ids(engine) == ["3"]


def test_with_no_wait_the_folder_is_asked_for_as_often_as_the_settings_are(tmp_path,
                                                                          monkeypatch):
    # The looks at what says whether there is an index come first (`store.asked`);
    # with no wait there are no others. A folder that the last of them lists and did
    # not find is asked for once more: it may have been made during that look.
    looks = getattr(store, "SETTINGS_LOOKS", 1) + 1
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.0, raising=False)
    monkeypatch.setattr(store, "SETTINGS_PAUSE", 0.0, raising=False)
    engine = made_again(tmp_path)
    asked = unlisted(monkeypatch, engine, looks)
    no_pause(monkeypatch)
    with pytest.raises(EngineError, match="cannot list the index") as caught:
        ids(engine)
    assert caught.value.status != 404 and len(asked) == looks
    assert ids(engine) == []


def test_another_error_of_the_listing_is_not_looked_for_longer(tmp_path, monkeypatch):
    looks = getattr(store, "SETTINGS_LOOKS", 1)
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", LONG_WAIT, raising=False)
    monkeypatch.setattr(store, "SETTINGS_PAUSE", 0.0, raising=False)
    engine = made_again(tmp_path)
    asked = unlisted(monkeypatch, engine, None,
                     PermissionError(errno.EACCES, "Permission denied"))
    no_pause(monkeypatch)
    with pytest.raises(EngineError, match="cannot list the index") as caught:
        ids(engine)
    assert caught.value.status != 404 and len(asked) == looks
