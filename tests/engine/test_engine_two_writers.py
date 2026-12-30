"""Two writers on one index in a folder, and a "no such file" for the settings in the
look a writer takes after it stored its events.

A writer of new events holds no lock. After its events are stored it looks whether
the index is still the one they were written for, and when it is gone it removes what
it wrote and tells its caller to send the events again. A shared folder can answer
"no such file" once for settings that are there. The writer took that for a deleted
index and removed its segment, which the other writer had named in the commit record
a moment before: every search of the index failed until an operator repaired it.

What holds now: the settings are asked for again before "not there" is believed
(`store.asked`), and whatever the writer concluded, it removes nothing a stored
commit record speaks for; it then says that it does not know, and not "send them
again". The last tests keep the settings away for every look and from every listing,
as for an index that is deleted, to get past the first to the second.
"""

import builtins
import errno
import os

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import store
from trailgrep.engine.chunk.engine import ChunkEngine


@pytest.fixture(autouse=True)
def no_pause(monkeypatch):
    """No test here waits between two looks at the settings."""
    monkeypatch.setattr(store, "SETTINGS_PAUSE", 0.0, raising=False)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": "e%d" % number, "n": number}


def opened(root):
    """An engine on the folder, as another process would open it."""
    return ChunkEngine(str(root), scan_workers=0)


def ids(reader):
    found = reader.search(["t"], {"size": 5000, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    return sorted(int(hit["_source"]["_id"][1:]) for hit in found["hits"]["hits"])


def state(root):
    try:
        return ids(opened(root))
    except EngineError as err:
        return "search fails: %s" % (str(err)[:110],)


FIRST = [event(number) for number in range(3)]
BATCH = [event(3 + number) for number in range(3)]
OTHER = [event(100 + number) for number in range(3)]


class Settings(object):
    """Answer "no such file" for reads of the settings of `t`, from the `at`-th read
    on: `wrong` of them, or every one when `wrong` is None, and then no listing of
    the folder shows the file either. Before the first of them, `meanwhile` runs
    once: what another writer does between this writer's receipt and its look at the
    index."""

    def __init__(self, patch, root, at, wrong=1, meanwhile=None):
        self.reads, self.answered = 0, 0
        folder = os.path.join(str(root), "trailgrep-t")
        wanted = os.path.join(folder, "index.json")
        real, listdir = builtins.open, os.listdir

        def opening(path, mode="r", *args, **kwargs):
            if mode in ("r", "rb") and isinstance(path, (str, os.PathLike)) \
                    and os.fspath(path) == wanted:
                self.reads += 1
                if self.reads >= at and (wrong is None or self.reads < at + wrong):
                    if not self.answered and meanwhile is not None:
                        patch.setattr(builtins, "open", real)
                        meanwhile()
                        patch.setattr(builtins, "open", opening)
                    self.answered += 1
                    raise FileNotFoundError(errno.ENOENT, "No such file or directory", wanted)
            return real(path, mode, *args, **kwargs)

        def listing(path="."):
            names = listdir(path)
            if wrong is None and self.answered and os.fspath(path) == folder:
                names = [name for name in names if name != "index.json"]
            return names

        patch.setattr(builtins, "open", opening)
        patch.setattr(os, "listdir", listing)


@pytest.fixture
def first(tmp_path):
    """The first writer, with one batch stored in the index `t`."""
    writer = opened(tmp_path)
    writer.create_index("t")
    assert writer.ingest("t", FIRST) == {"ingested": 3, "rejected": 0}
    return writer


# The reads of the settings in one ingest: the writer's first look, then the look
# after its events are stored. The second is the one that is answered wrongly.


def test_one_wrong_answer_does_not_remove_what_the_other_writer_named(
        tmp_path, monkeypatch, first):
    second = opened(tmp_path)
    with monkeypatch.context() as patch:
        fault = Settings(patch, tmp_path, at=2, meanwhile=lambda: second.ingest("t", OTHER))
        said = first.ingest("t", BATCH)
    assert fault.answered == 1
    assert said == {"ingested": 3, "rejected": 0}, "the index is there: the events are stored"
    assert state(tmp_path) == [0, 1, 2, 3, 4, 5, 100, 101, 102]


def test_one_wrong_answer_with_nobody_else_writing_is_no_deleted_index(
        tmp_path, monkeypatch, first):
    with monkeypatch.context() as patch:
        fault = Settings(patch, tmp_path, at=2)
        assert first.ingest("t", BATCH) == {"ingested": 3, "rejected": 0}
    assert fault.answered == 1
    assert state(tmp_path) == [0, 1, 2, 3, 4, 5]


def test_settings_that_stay_away_remove_nothing_a_commit_record_names(
        tmp_path, monkeypatch, first):
    """The folder says every time that the settings are not there, and lists none, so
    the writer takes the index for deleted. The other writer has named its segment
    in the commit record: it stays, and the call says that it does not know."""
    second = opened(tmp_path)
    with monkeypatch.context() as patch:
        fault = Settings(patch, tmp_path, at=2, wrong=None,
                         meanwhile=lambda: second.ingest("t", OTHER))
        with pytest.raises(EngineError) as unknown:
            first.ingest("t", BATCH)
    assert fault.answered >= 2, "asked more than once before it was believed"
    said = unknown.value
    assert said.unknown is True and said.status == 503, "not: send them again"
    assert said.pending["kind"] == "index" and said.pending["accepted"] == 3
    assert state(tmp_path) == [0, 1, 2, 3, 4, 5, 100, 101, 102]
    # The caller asks before it sends anything again, and is told they are stored.
    assert opened(tmp_path).resolve("t", said.pending) is True
    assert state(tmp_path) == [0, 1, 2, 3, 4, 5, 100, 101, 102]


def test_settings_that_stay_away_remove_nothing_a_merge_took_in(
        tmp_path, monkeypatch, first):
    """As above, and the other writer has merged the segment away since: the commit
    record says it is removed, and its events are in the merged segment. Told to
    send them again, the caller would store them twice."""
    second = opened(tmp_path)

    def merged():
        second.ingest("t", OTHER)
        assert second.compact("t") == 1

    with monkeypatch.context() as patch:
        fault = Settings(patch, tmp_path, at=2, wrong=None, meanwhile=merged)
        with pytest.raises(EngineError) as unknown:
            first.ingest("t", BATCH)
    assert fault.answered >= 2 and unknown.value.unknown is True
    assert opened(tmp_path).resolve("t", unknown.value.pending) is True
    assert state(tmp_path) == [0, 1, 2, 3, 4, 5, 100, 101, 102]


def test_settings_that_stay_away_with_nobody_else_writing_take_the_events_back(
        tmp_path, monkeypatch, first):
    """No record names the segment and its receipt stands: the writer removes both,
    and "send them again" is true. The batch that is sent again is stored once."""
    with monkeypatch.context() as patch:
        fault = Settings(patch, tmp_path, at=2, wrong=None)
        with pytest.raises(EngineError) as refused:
            first.ingest("t", BATCH)
    assert fault.answered >= 2
    assert refused.value.status == 409 and refused.value.unknown is False
    assert state(tmp_path) == [0, 1, 2]
    assert first.ingest("t", BATCH) == {"ingested": 3, "rejected": 0}
    assert state(tmp_path) == [0, 1, 2, 3, 4, 5]


def test_an_index_that_was_deleted_is_still_a_deleted_index(tmp_path, first):
    """What the look is for: the index is deleted while a writer writes to it."""
    other = opened(tmp_path)

    def source():
        yield BATCH[0]
        other.delete_index("t")
        other.create_index("t")
        other.ingest("t", OTHER)

    with pytest.raises(EngineError) as refused:
        first.ingest("t", source())
    assert refused.value.status == 409 and refused.value.unknown is False
    assert state(tmp_path) == [100, 101, 102]
    folder = os.path.join(str(tmp_path), "trailgrep-t")
    assert len([name for name in os.listdir(folder) if name.endswith(".tgs")]) == 1, \
        "what the late writer wrote is gone"
