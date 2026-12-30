"""A commit record or a reservation that is in place, and a folder that says it is not.

A commit record and the reservation of a receipt are written to a temporary file and
linked into place under their names, and the temporary file is removed. From the
link on they are there for everyone.

Removing the temporary file of a commit record could fail, and that was taken for a
record that could not be written. The one that rewrote the index then took away the
segment it had just written in the place of others, as what an uncommitted rewrite
leaves: the record that named the segment stayed, and every search of the index
ended with "the index is damaged". A folder that is mounted over a network can also
say that the name of a link is taken when the link itself has just taken it.

Now a temporary file that cannot be removed is left for the sweep, and a link that is
said to have found its name taken is looked at: when the name holds the file that
was linked, the link took it.
"""

import errno
import os

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk.engine import ChunkEngine


def pair(root):
    def open_one(cache):
        return ChunkEngine(str(root / "data"), scan_workers=0,
                           cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)

    writer, other = open_one("writer"), open_one("reader")
    writer.create_index("t")
    return writer, other


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": str(number), "n": number}


def ids(reader):
    found = reader.search(["t"], {"size": 100, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    assert found["hits"]["total"]["value"] == len(found["hits"]["hits"])
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def temporary_of(path, prefix):
    name = os.path.basename(str(path))
    return name.startswith(prefix) and name.endswith(".tmp")


def stuck(monkeypatch, prefix, error):
    """Make the temporary files of what is linked into place under names that begin
    with `prefix` fail to be removed. Returns the names that were asked for."""
    real = os.unlink
    asked = []

    def unlink(path, *args, **kwargs):
        if temporary_of(path, prefix):
            asked.append(os.path.basename(str(path)))
            raise error
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", unlink)
    return asked


def taken(monkeypatch, prefix):
    """Make the link of what is put in place under names that begin with `prefix` say
    that its name is taken after it has taken it, as a folder does that carries a
    request out twice. Returns the names that were linked."""
    real = os.link
    linked = []

    def link(source, target, *args, **kwargs):
        real(source, target, *args, **kwargs)
        if temporary_of(source, prefix):
            linked.append(os.path.basename(str(target)))
            raise FileExistsError(errno.EEXIST, "File exists", str(target))

    monkeypatch.setattr(os, "link", link)
    return linked


@pytest.mark.parametrize("error", [
    FileNotFoundError(errno.ENOENT, "No such file or directory"),
    OSError(errno.ESTALE, "Stale file handle"),
    PermissionError(errno.EACCES, "Permission denied")])
def test_a_temporary_file_that_cannot_be_removed_does_not_undo_a_compaction(
        tmp_path, monkeypatch, error):
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    asked = stuck(monkeypatch, "commit.", error)
    assert writer.compact("t") == 1
    assert asked
    monkeypatch.undo()
    # The record that names the merged segment is there, and so is the segment.
    assert ids(other) == ["1", "2"]
    assert ids(writer) == ["1", "2"]
    writer.ingest("t", [event(3)])
    assert ids(other) == ["1", "2", "3"]


def test_a_record_whose_link_is_said_to_have_found_its_name_taken_is_published(
        tmp_path, monkeypatch):
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    linked = taken(monkeypatch, "commit.")
    assert writer.compact("t") == 1
    assert linked
    monkeypatch.undo()
    assert ids(other) == ["1", "2"]
    assert ids(writer) == ["1", "2"]


def test_a_record_whose_name_another_has_taken_is_still_refused(tmp_path, monkeypatch):
    writer, other = pair(tmp_path)
    writer.ingest("t", [event(1)])
    writer.ingest("t", [event(2)])
    real = os.link

    def link(source, target, *args, **kwargs):
        if temporary_of(source, "commit."):
            # Somebody else wrote the record of this number first.
            with open(str(target), "xb") as out:
                out.write(b"not this record")
        return real(source, target, *args, **kwargs)

    monkeypatch.setattr(os, "link", link)
    with pytest.raises(EngineError):
        writer.compact("t")
    monkeypatch.undo()
    # Nothing of the rewrite stayed beside the temporary files the sweep removes.
    left = [name for name in os.listdir(writer._folder("t").path)
            if name.endswith(".tmp") and name.startswith("commit.")]
    assert not left


def test_a_reservation_whose_link_is_said_to_have_found_its_name_taken_is_the_writers(
        tmp_path, monkeypatch):
    writer, other = pair(tmp_path)
    linked = taken(monkeypatch, "added.")
    answer = writer.ingest("t", [event(1)])
    assert answer["ingested"] == 1 and not answer["rejected"]
    assert linked
    monkeypatch.undo()
    assert ids(other) == ["1"]
    assert ids(writer) == ["1"]
    looked = other._folder("t").survey()
    assert not looked.voids and not looked.publishing and not looked.loose
