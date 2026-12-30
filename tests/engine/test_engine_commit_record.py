"""The commit record of a rewrite, when one call of the store around it misbehaves.

In a folder the record is linked into place under its name and its temporary file is
removed. A shared folder (NFS, SMB, a FUSE mount) may carry either call out and answer
it with an error, or answer a request it was sent twice: "file exists" for the link
that made the file, "no such file" for the unlink that removed it. The record is
stored all the same and names the segment the rewrite wrote. A writer that took the
answer for a failure removed that segment on its way out of the lock: every search
of the index failed, and the repair the error asks for went on without every event.

What holds now: the name of the record is read after any answer but a plain yes, and
a segment is removed on the way out only when no record that is stored names it.
"""

import builtins
import errno
import os
import time

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import commit, store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.query import execute, parse


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": "e%d" % number, "n": number}


def opened(root):
    """An engine on the folder, as a new process would open it."""
    return ChunkEngine(str(root), scan_workers=0)


def filled(root, calls=4, per=3):
    """An index `t` with `calls` acknowledged batches of `per` events: the engine and
    how many events there are."""
    writer = opened(root)
    writer.create_index("t")
    for call in range(calls):
        batch = [event(call * per + number) for number in range(per)]
        assert writer.ingest("t", batch) == {"ingested": per, "rejected": 0}
    return writer, calls * per


def ids(reader):
    """The numbers of the events a search returns, each as often as it came back."""
    found = reader.search(["t"], {"size": 5000, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    return sorted(int(hit["_source"]["_id"][1:]) for hit in found["hits"]["hits"])


def state(root):
    """What another process finds: the events, or the error of its search."""
    try:
        return ids(opened(root))
    except EngineError as err:
        return "search fails: %s" % (str(err)[:100],)


def count(reader):
    """`(count, says it is exact)` of a count over the index."""
    result = execute(parse("_index=t | stats count() as n"), reader, None, None)
    return result.rows[0][0], bool(result.meta.get("exact")) and not result.meta.get("partial")


def folder_of(root):
    return os.path.join(str(root), "trailgrep-t")


def files(root, end):
    return sorted(name for name in os.listdir(folder_of(root)) if name.endswith(end))


def io_error(path):
    return OSError(errno.EIO, "Input/output error", str(path))


def no_such_file(path):
    return FileNotFoundError(errno.ENOENT, "No such file or directory", str(path))


def file_exists(path):
    return FileExistsError(errno.EEXIST, "File exists", str(path))


class Once(object):
    """Make one call on a commit record misbehave, once: `what` is `link` (picked by
    the name the record gets), `unlink` (by its temporary file) or `open` (a read of
    the record). `carried_out` says whether the call is done before `make(path)` is
    raised. `after`: another one that has to have happened first. `fired` is the path
    it happened on."""

    def __init__(self, patch, root, what, make, carried_out, after=None):
        self.fired = None
        owner = builtins if what == "open" else os
        real = getattr(owner, what)

        def wrapped(*args, **kwargs):
            path = os.fspath(args[1] if what == "link" else args[0])
            reads = what != "open" or (args[1] if len(args) > 1
                                       else kwargs.get("mode", "r")) in ("r", "rb")
            name = os.path.basename(path)
            if self.fired is None and reads and os.path.dirname(path) == folder_of(root) \
                    and (after is None or after.fired) and name.startswith(commit.PREFIX) \
                    and name.endswith(".tmp") == (what == "unlink"):
                self.fired = path
                if carried_out:
                    real(*args, **kwargs)
                raise make(path)
            return real(*args, **kwargs)

        patch.setattr(owner, what, wrapped)


#: One call that misbehaves while the commit record of a rewrite is written. In each
#: of them the record is stored.
STORED = {
    "the unlink of the temporary file fails": ("unlink", io_error, False),
    "the unlink of the temporary file is answered twice": ("unlink", no_such_file, True),
    "the link is carried out and answered 'file exists'": ("link", file_exists, True),
    "the link is carried out and answered with an I/O error": ("link", io_error, True),
}


@pytest.mark.parametrize("fault", sorted(STORED))
def test_a_merge_whose_record_is_stored_is_a_merge_that_was_done(tmp_path, monkeypatch, fault):
    writer, stored = filled(tmp_path)
    what, make, carried_out = STORED[fault]
    with monkeypatch.context() as patch:
        hit = Once(patch, tmp_path, what, make, carried_out)
        assert writer.compact("t") == 1
    assert hit.fired
    assert state(tmp_path) == list(range(stored)), fault
    assert len(files(tmp_path, ".tgs")) == 1, "the merged segment, and it alone"
    assert count(opened(tmp_path)) == (stored, True)


def test_an_index_whose_record_was_stored_needs_no_repair(tmp_path, monkeypatch):
    writer, stored = filled(tmp_path)
    with monkeypatch.context() as patch:
        Once(patch, tmp_path, "unlink", io_error, False)
        writer.compact("t")
    reader = opened(tmp_path)
    assert ids(reader) == list(range(stored))
    assert reader.repair("t")["lost_segments"] == [], "nothing was lost"
    assert count(reader) == (stored, True)


def test_an_ingest_whose_merge_met_the_fault_leaves_the_index_whole(tmp_path, monkeypatch):
    writer, stored = filled(tmp_path, calls=7)      # the eighth batch sets off a merge
    with monkeypatch.context() as patch:
        # The first record this call writes is the one of its merge.
        hit = Once(patch, tmp_path, "unlink", io_error, False)
        said = writer.ingest("t", [event(stored + number) for number in range(3)])
    assert hit.fired and said == {"ingested": 3, "rejected": 0}
    assert state(tmp_path) == list(range(stored + 3))


def test_a_deletion_whose_record_is_stored_is_done(tmp_path, monkeypatch):
    writer, stored = filled(tmp_path)
    with monkeypatch.context() as patch:
        hit = Once(patch, tmp_path, "link", file_exists, True)
        writer.delete_matching("t", '_id:"e1"')
    assert hit.fired
    assert state(tmp_path) == [number for number in range(stored) if number != 1]


def test_the_first_record_of_an_index_is_known_when_its_link_is_answered_twice(
        tmp_path, monkeypatch):
    writer = opened(tmp_path)
    with monkeypatch.context() as patch:
        hit = Once(patch, tmp_path, "link", file_exists, True)
        writer.create_index("t")
    assert hit.fired
    assert writer.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert state(tmp_path) == [1]


def test_the_temporary_file_that_stayed_goes_when_it_is_old(tmp_path, monkeypatch):
    writer, stored = filled(tmp_path)
    with monkeypatch.context() as patch:
        hit = Once(patch, tmp_path, "unlink", io_error, False)
        writer.compact("t")
    assert files(tmp_path, ".tmp") == [os.path.basename(hit.fired)]
    writer.compact("t")
    assert files(tmp_path, ".tmp") == [os.path.basename(hit.fired)], "kept while it is new"
    os.utime(hit.fired, (time.time() - 2 * store.STALE_SECONDS,) * 2)
    writer.compact("t")                              # whoever holds the lock sweeps
    assert files(tmp_path, ".tmp") == [] and state(tmp_path) == list(range(stored))


def test_a_folder_that_is_not_synced_after_the_link_holds_the_record(tmp_path, monkeypatch):
    """The record is linked and the call after it fails, the one that has the folder
    written to disk. The record is stored, so the merge is done."""
    writer, stored = filled(tmp_path)
    link, sync, linked, failed = os.link, store.sync_folder, [], []

    def links(source, target, *args, **kwargs):
        link(source, target, *args, **kwargs)
        if os.path.basename(os.fspath(target)).startswith(commit.PREFIX):
            linked.append(target)

    def fails(path):
        if linked and not failed:
            failed.append(path)
            raise io_error(path)
        return sync(path)

    with monkeypatch.context() as patch:
        patch.setattr(os, "link", links)
        patch.setattr(store, "sync_folder", fails)
        assert writer.compact("t") == 1
    assert len(failed) == 1
    assert state(tmp_path) == list(range(stored))
    assert len(files(tmp_path, ".tgs")) == 1, "the merged segment, and it alone"


# ------------------------------------------------- the record is not stored


def test_a_link_that_was_not_carried_out_is_a_merge_that_was_not_done(tmp_path, monkeypatch):
    writer, stored = filled(tmp_path)
    before = files(tmp_path, ".tgs")
    with monkeypatch.context() as patch:
        hit = Once(patch, tmp_path, "link", io_error, False)
        with pytest.raises(EngineError, match="cannot write the commit record"):
            writer.compact("t")
    assert hit.fired
    assert files(tmp_path, ".tgs") == before, "what the merge wrote is part of nothing"
    assert files(tmp_path, ".tmp") == []
    assert state(tmp_path) == list(range(stored))
    assert writer.compact("t") == 1 and state(tmp_path) == list(range(stored))


def test_a_name_another_record_has_is_a_rewrite_that_lost(tmp_path, monkeypatch):
    """The link is refused and what is under the name is another writer's record:
    this rewrite is part of nothing, and the index is read by that record."""
    writer, stored = filled(tmp_path)
    before = files(tmp_path, ".tgs")
    folder = writer._folder("t")
    real = os.link

    def link(source, target, *args, **kwargs):
        name = os.path.basename(target)
        if name.startswith(commit.PREFIX) and not os.path.exists(target):
            # Another writer has just written the record of this number: it names
            # the index as it was, without what this one merged.
            newest = folder.survey().record
            other = commit.Commit(commit.number_of(name), newest.index, newest.segments,
                                  newest.removed, time.time(), "another writer")
            with open(target, "wb") as out:
                out.write(other.pack())
        return real(source, target, *args, **kwargs)

    monkeypatch.setattr(os, "link", link)
    with pytest.raises(EngineError) as lost:
        writer.compact("t")
    monkeypatch.undo()
    assert lost.value.status == 409
    assert files(tmp_path, ".tgs") == before
    assert state(tmp_path) == list(range(stored))


# ------------------------------------------------- it cannot be told


def test_a_record_that_cannot_be_read_back_removes_nothing(tmp_path, monkeypatch):
    """The link is carried out and answered with an error, and the look at the name
    fails as well: two answers in a row that say nothing. The call says that it does
    not know. On the way out the records that are stored are read once more, and the
    segment this one names stays."""
    writer, stored = filled(tmp_path)
    with monkeypatch.context() as patch:
        link = Once(patch, tmp_path, "link", io_error, True)
        look = Once(patch, tmp_path, "open", io_error, False, after=link)
        with pytest.raises(EngineError, match="cannot be told"):
            writer.compact("t")
    assert link.fired and look.fired == link.fired
    assert state(tmp_path) == list(range(stored))
    reader = opened(tmp_path)
    assert len(reader._folder("t").live()) == 1, "the merge is the index"
    assert writer.compact("t") == 0 and state(tmp_path) == list(range(stored))
    assert len(files(tmp_path, ".tgs")) == 1, "and what it replaced is swept"


def test_nothing_is_removed_while_the_records_cannot_be_read(tmp_path, monkeypatch):
    """As above, and the store still does not answer on the way out of the lock: what
    the rewrite wrote stays, because the record that may be there would name it."""
    writer, stored = filled(tmp_path)
    before = files(tmp_path, ".tgs")
    real = builtins.open

    def unreadable(path, mode="r", *args, **kwargs):
        # From the link on, no commit record can be read.
        if mode == "rb" and link.fired \
                and os.path.basename(os.fspath(path)).startswith(commit.PREFIX):
            raise io_error(path)
        return real(path, mode, *args, **kwargs)

    with monkeypatch.context() as patch:
        link = Once(patch, tmp_path, "link", io_error, True)
        patch.setattr(builtins, "open", unreadable)
        with pytest.raises(EngineError, match="cannot be told"):
            writer.compact("t")
    assert link.fired
    assert len(files(tmp_path, ".tgs")) == len(before) + 1, "nothing was removed"
    assert state(tmp_path) == list(range(stored))


def test_a_segment_a_record_names_is_not_discarded(tmp_path):
    """Whatever a caller concluded: `discard` reads the records that are stored."""
    writer, stored = filled(tmp_path)
    writer.compact("t")
    folder = writer._folder("t")
    (live,) = folder.live()
    assert folder.discard([live.id]) == [live.id]
    assert state(tmp_path) == list(range(stored))
    with folder.locked():
        assert folder.discard([live.id]) == [live.id], "with the lock held as well"
    assert state(tmp_path) == list(range(stored))


def test_discard_removes_nothing_when_the_folder_cannot_be_listed(tmp_path, monkeypatch):
    writer, stored = filled(tmp_path, calls=1)
    folder = writer._folder("t")
    wanted = [name[:-len(".tgs")] for name in files(tmp_path, ".tgs")] + ["0000000000000-00"]
    real = os.listdir

    def listdir(path="."):
        if os.fspath(path) == folder_of(tmp_path):
            raise io_error(path)
        return real(path)

    with monkeypatch.context() as patch:
        patch.setattr(os, "listdir", listdir)
        assert folder.discard(wanted) == sorted(wanted)
    assert state(tmp_path) == list(range(stored))


def test_discard_still_removes_a_rewrite_no_record_names(tmp_path):
    """What it is for: a rewrite that was not committed goes on the way out."""
    writer, stored = filled(tmp_path)
    before = files(tmp_path, ".tgs")
    folder = writer._folder("t")

    class Stopped(Exception):
        pass

    with pytest.raises(Stopped):
        with folder.locked():
            live = folder.live()
            folder.write("0000000000001-000000000001", [], b"", {},
                         replaces=[segment.id for segment in live],
                         index_uid=live[0].index_uid)
            assert len(files(tmp_path, ".tgs")) == len(before) + 1
            raise Stopped()
    assert files(tmp_path, ".tgs") == before
    assert state(tmp_path) == list(range(stored))


# ------------------------------------------------- in a bucket


def in_bucket(tmp_path):
    return ChunkEngine(str(tmp_path / "chunks"), scan_workers=0, as_bucket=True,
                       list_seconds=0, lease_settle=0, cache_dir=str(tmp_path / "cache"))


def test_a_refused_record_that_cannot_be_read_back_removes_nothing_in_a_bucket(
        tmp_path, monkeypatch):
    """The request that writes the record is sent twice: the first is carried out,
    the second is refused, and the look at what has the name fails. Taken for
    another writer's record, the segment this record names was removed."""
    engine = in_bucket(tmp_path)
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    put, get = engine.bucket.put_if_absent, engine.bucket.get
    sent = []

    def put_if_absent(key, data):
        if commit.PREFIX in key:
            sent.append(key)
            put(key, data)
            return False                    # the answer to the second sending
        return put(key, data)

    def get_fails(key):
        if key in sent and len(sent) == 1:
            sent.append(None)
            raise EngineError("chunk engine: cannot read %s: no answer" % (key,))
        return get(key)

    monkeypatch.setattr(engine.bucket, "put_if_absent", put_if_absent)
    monkeypatch.setattr(engine.bucket, "get", get_fails)
    with pytest.raises(EngineError, match="cannot be told"):
        engine.compact("t")
    monkeypatch.undo()
    assert sent[1:] == [None]
    reader = in_bucket(tmp_path)
    assert ids(reader) == [1, 2] and len(reader._folder("t").live()) == 1


def test_a_segment_a_record_names_is_not_discarded_in_a_bucket(tmp_path):
    engine = in_bucket(tmp_path)
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    engine.compact("t")
    folder = engine._folder("t")
    (live,) = folder.live()
    assert folder.discard([live.id]) == [live.id]
    assert ids(in_bucket(tmp_path)) == [1, 2]


# ------------------------------------------------- in a store without conditions


def without_conditions(tmp_path):
    """A store of a plugin, which cannot write only when nothing is there: the store
    and an engine on it. The record is written there with a plain request."""
    from trailgrep.objstore import LocalStore

    class Plain(object):
        def __init__(self, root):
            self._store = LocalStore(root)

        def __getattr__(self, name):
            if name in ("put_if_match", "put_if_absent", "read_tagged"):
                raise AttributeError(name)
            return getattr(self._store, name)

    plain = Plain(str(tmp_path / "data"))
    return plain, ChunkEngine("store://plain", store=plain, scan_workers=0, lease_settle=0,
                              cache_dir=str(tmp_path / "cache"))


def record_times_out(plain, monkeypatch, carried_out):
    """The first write of a commit record does not answer. Returns the list the
    request is put into, as `(key, data)`."""
    real, sent = plain._store.put, []

    def put(key, data):
        if commit.PREFIX in key and not sent:
            sent.append((key, data))
            if carried_out:
                real(key, data)
            raise OSError("the request timed out")
        return real(key, data)

    monkeypatch.setattr(plain._store, "put", put)
    return sent


def stored_there(tmp_path):
    """What another process finds in that store: the events and how many segments."""
    reader = without_conditions(tmp_path)[1]
    return ids(reader), len(reader._folder("t").live())


def test_a_record_that_was_stored_without_an_answer_is_a_merge_that_was_done(
        tmp_path, monkeypatch):
    plain, engine = without_conditions(tmp_path)
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    sent = record_times_out(plain, monkeypatch, carried_out=True)
    engine.compact("t")
    monkeypatch.undo()
    assert len(sent) == 1 and stored_there(tmp_path) == ([1, 2], 1)
    engine.ingest("t", [event(3)])
    without_conditions(tmp_path)[1].compact("t")
    assert stored_there(tmp_path) == ([1, 2, 3], 1)


def test_a_record_that_arrives_after_its_call_finds_the_segment_it_names(
        tmp_path, monkeypatch):
    """The request is not carried out while the call waits, and the store carries it
    out later. A writer that removed its merge because the call had failed left a
    record that names a segment nobody has."""
    plain, engine = without_conditions(tmp_path)
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    sent = record_times_out(plain, monkeypatch, carried_out=False)
    with pytest.raises(EngineError, match="cannot be told"):
        engine.compact("t")
    monkeypatch.undo()
    assert stored_there(tmp_path) == ([1, 2], 2), "not merged, and whole"
    plain._store.put(*sent[0])
    assert stored_there(tmp_path) == ([1, 2], 1), "merged, and whole"


def test_a_record_that_never_arrives_is_a_merge_that_is_made_again(tmp_path, monkeypatch):
    plain, engine = without_conditions(tmp_path)
    engine.create_index("t")
    for number in (1, 2):
        engine.ingest("t", [event(number)])
    record_times_out(plain, monkeypatch, carried_out=False)
    with pytest.raises(EngineError, match="cannot be told"):
        engine.compact("t")
    monkeypatch.undo()
    engine.compact("t")
    assert stored_there(tmp_path) == ([1, 2], 1)


def test_the_first_record_that_was_stored_without_an_answer_is_an_index(
        tmp_path, monkeypatch):
    plain, engine = without_conditions(tmp_path)
    sent = record_times_out(plain, monkeypatch, carried_out=True)
    engine.create_index("t")
    monkeypatch.undo()
    assert len(sent) == 1
    engine.ingest("t", [event(1)])
    assert stored_there(tmp_path) == ([1], 1)
