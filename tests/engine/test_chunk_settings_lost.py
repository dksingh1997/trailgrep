"""An index that came back from a copy without its settings (`index.json`) is not
started over by the next creation of an index of its name.

`index.json` sorts after the segments, the receipts and the commit record, so a copy
that goes by names and is cut off (a restore that was stopped, a disk that filled, a
replication that had not caught up) holds every event and no settings. The engine
knows the state: `unlisted_indexes` names it and `trailgrep engine verify` reports
`SettingsMissing`. Putting `index.json` back makes the index whole again.

`create_index` of that name once answered as for a new index and removed the events:
in a bucket at once, in a folder with the first ingest. It is what `trailgrep
collect`, a connection and the server's own indexes call for the index they write to,
so the first run after such a restore did it. Now it refuses and changes nothing. An
index whose deletion was cut off has the mark of that deletion and is made anew, as
before; so is a name under which only segments are left that no commit record and no
receipt names.
"""

import os
import shutil

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import commit, receipt
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.segment import SUFFIX
from trailgrep.engine.chunk.store import META_FILE

PLACES = pytest.mark.parametrize("bucket", [False, True], ids=["folder", "bucket"])
EVERYTHING = {"size": 100, "track_total_hits": True, "query": {"match_all": {}}}


class Stopped(BaseException):
    """The process ends here."""


def open_engine(root, bucket, cache):
    """An engine over the one data folder, as another process opens it."""
    return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=bucket,
                       cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json", "_id": str(number),
            "n": number}


def ids_of(found):
    return sorted(int(hit["_source"]["_id"]) for hit in found["hits"]["hits"])


def files(root, ending=""):
    return dict((name, os.path.join(folder, name))
                for folder, _folders, names in os.walk(str(root / "data"))
                for name in names if name.endswith(ending) and not name.endswith(".tmp"))


def stored(root):
    """The names of the segments, commit records and receipts under the root."""
    return sorted(name for name in files(root)
                  if name.endswith(SUFFIX) or commit.number_of(name) is not None
                  or receipt.parts_of(name) is not None)


def written(root, bucket):
    """An index of 15 events, all answered `ingested`, in two segments' worth of
    calls. Returns the engine that wrote it."""
    writer = open_engine(root, bucket, "writer")
    writer.create_index("t")
    assert writer.ingest("t", [event(n) for n in range(10)]) == {"ingested": 10, "rejected": 0}
    writer.compact("t")
    assert writer.ingest("t", [event(n) for n in range(10, 15)]) == {"ingested": 5, "rejected": 0}
    writer.compact("t")
    found = open_engine(root, bucket, "check").search(["t"], EVERYTHING)
    assert ids_of(found) == list(range(15)) and not found.get("partial")
    return writer


def restored_without_settings(tmp_path, bucket):
    """A copy of the data folder of that index that was cut off before `index.json`.
    Returns the root of the copy, the path the settings have in the source, and the
    segments of the copy by name."""
    first = tmp_path / "first"
    written(first, bucket).close()
    root = tmp_path / "restored"
    shutil.copytree(str(first / "data"), str(root / "data"),
                    ignore=lambda folder, names: [name for name in names
                                                  if name in (META_FILE, "lock")])
    segments = files(root, SUFFIX)
    assert segments and META_FILE not in files(root)
    return root, files(first)[META_FILE], segments


def finish_the_copy(root, settings):
    """The copy goes on where it was cut off: `index.json` arrives."""
    folder = os.path.dirname(next(iter(files(root, SUFFIX).values())))
    shutil.copy(settings, os.path.join(folder, META_FILE))


@PLACES
def test_the_state_is_known_and_the_settings_put_back_make_it_whole(tmp_path, bucket):
    root, settings, segments = restored_without_settings(tmp_path, bucket)
    engine = open_engine(root, bucket, "operator")
    assert engine.list_indexes() == []
    assert engine.unlisted_indexes() == ["t"]
    finish_the_copy(root, settings)
    found = open_engine(root, bucket, "after").search(["t"], EVERYTHING)
    assert ids_of(found) == list(range(15)) and not found.get("partial")
    assert open_engine(root, bucket, "verify").verify_index("t", deep=True)["events"] == 15


@PLACES
def test_creating_the_index_again_is_refused_and_keeps_the_events(tmp_path, bucket):
    root, settings, segments = restored_without_settings(tmp_path, bucket)
    before = stored(root)
    collector = open_engine(root, bucket, "collector")
    # What `trailgrep collect`, a connection and the server's own indexes do before
    # they write.
    with pytest.raises(EngineError) as refused:
        collector.create_index("t")
    said = str(refused.value)
    assert refused.value.status == 409
    assert "'t'" in said and META_FILE in said and "trailgrep engine verify" in said
    assert not collector.index_exists("t") and collector.unlisted_indexes() == ["t"]
    assert stored(root) == before and len(before) > len(segments)
    # The same answer a second time, and for a caller that insists on a new index.
    with pytest.raises(EngineError):
        open_engine(root, bucket, "again").create_index("t", exist_ok=False)
    assert all(os.path.exists(path) for path in segments.values())
    finish_the_copy(root, settings)
    found = open_engine(root, bucket, "after").search(["t"], EVERYTHING)
    assert ids_of(found) == list(range(15)) and not found.get("partial")
    assert open_engine(root, bucket, "verify").verify_index("t", deep=True)["events"] == 15
    # With its settings the index is there, and the collector writes to it.
    collector = open_engine(root, bucket, "collector-2")
    collector.create_index("t")
    assert collector.ingest("t", [event(99)]) == {"ingested": 1, "rejected": 0}
    found = open_engine(root, bucket, "last").search(["t"], EVERYTHING)
    assert ids_of(found) == list(range(15)) + [99]


@PLACES
def test_an_index_whose_deletion_was_cut_off_is_made_anew(tmp_path, bucket, monkeypatch):
    """The deletion got as far as the settings and no further: the segments and the
    commit record are still stored, with the mark of the deletion."""
    root = tmp_path / "one"
    written(root, bucket).close()
    deleter = open_engine(root, bucket, "deleter")

    before = stored(root)
    delete, unlink = (deleter.bucket.delete if bucket else None), os.unlink

    def stop(key, *args, **kwargs):
        # The first segment, commit record or receipt that is to go is where it ends.
        name = os.path.basename(os.fspath(key))
        if name in before:
            raise Stopped()
        return (delete if bucket else unlink)(key, *args, **kwargs)

    with monkeypatch.context() as patch:
        if bucket:
            patch.setattr(deleter.bucket, "delete", stop)
        else:
            patch.setattr(os, "unlink", stop)
        with pytest.raises(Stopped):
            deleter.delete_index("t")
    assert stored(root) == before and len(before) > len(files(root, SUFFIX)) > 0
    creator = open_engine(root, bucket, "creator")
    assert not creator.index_exists("t")
    creator.create_index("t")
    assert creator.list_indexes() == ["t"]
    assert ids_of(open_engine(root, bucket, "empty").search(["t"], EVERYTHING)) == []
    assert creator.ingest("t", [event(99)]) == {"ingested": 1, "rejected": 0}
    assert ids_of(open_engine(root, bucket, "new").search(["t"], EVERYTHING)) == [99]


@PLACES
def test_segments_that_nothing_names_do_not_stop_a_creation(tmp_path, bucket):
    """No settings, no commit record, no receipt: what is stored is of nothing."""
    root, settings, segments = restored_without_settings(tmp_path, bucket)
    for name, path in files(root).items():
        if commit.number_of(name) is not None or receipt.parts_of(name) is not None:
            os.unlink(path)
    creator = open_engine(root, bucket, "creator")
    creator.create_index("t")
    assert creator.ingest("t", [event(99)]) == {"ingested": 1, "rejected": 0}
    assert ids_of(open_engine(root, bucket, "new").search(["t"], EVERYTHING)) == [99]
