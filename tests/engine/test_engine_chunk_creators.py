"""Chunk engine: two creators of one index at the same moment end with one index.

Two nodes that start on an empty folder or bucket both make sure that their index is
there. The lock of a folder and the lease of a bucket keep them apart where both see
it. Where they do not (a folder that two machines mount, each with locks of its own;
two machines whose clocks disagree about a lease), or where a look was answered
wrongly, the second creator was inside the gap of the first, between its look and its
settings. The first settings were written over whatever was there, and each creator
removed the commit records it found: the index got the identity of the one that wrote
last, events the other had stored under its own were no longer read, or the index was
left with settings and no record and every search called it damaged.

The second creator is put into the gap at a named step: nothing here waits or races.
"""

import errno
import os
import subprocess
import sys

import pytest

from trailgrep.engine.chunk import commit, store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.objstore import LocalStore
from trailgrep.objstore import lease as leases

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_faults import event, ids  # noqa: E402

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

pytestmark = pytest.mark.skipif(fcntl is None, reason="no file locks on this system")

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "src")


class Plain(object):
    """A store with the methods every store has and no more: it cannot write on a
    condition."""

    def __init__(self, root):
        self._store = LocalStore(root)

    def __getattr__(self, name):
        if name in ("put_if_match", "put_if_absent", "read_tagged"):
            raise AttributeError(name)
        return getattr(self._store, name)


class Spot(object):
    """One place where indexes are kept. `open()` gives another engine on it each
    time, as another process or another machine would be."""

    def __init__(self, root, kind):
        self.root, self.kind, self.count = root, kind, 0

    def open(self):
        self.count += 1
        cache = str(self.root / ("cache-%d" % self.count))
        if self.kind == "folder":
            return ChunkEngine(str(self.root / "chunks"), scan_workers=0)
        if self.kind == "bucket":
            return ChunkEngine(str(self.root / "chunks"), scan_workers=0, as_bucket=True,
                               list_seconds=0, lease_settle=0, cache_dir=cache)
        made = LocalStore if self.kind == "lake" else Plain
        return ChunkEngine("store://lake", store=made(str(self.root / "chunks")),
                           cache_dir=cache, lease_settle=0, list_seconds=0, scan_workers=0)

    def records(self):
        """The names of the commit records there are."""
        return sorted(path.name for path in (self.root / "chunks").rglob(commit.PREFIX + "*"))


@pytest.fixture(params=["folder", "bucket", "lake", "plain"])
def spot(request, tmp_path):
    return Spot(tmp_path, request.param)


def inside(monkeypatch, engine, step, act):
    """Have `act()` run once inside the creation of the index `t` by `engine`: after
    its look with the lock held (`look`), or after its first commit record and before
    its settings (`record`)."""
    folder = engine._folder("t", must_exist=False)
    name = {"look": "start", "record": "write_meta"}[step]
    real, ran = getattr(folder, name), []

    def hooked(*args, **kwargs):
        if not ran:
            ran.append(True)
            act()
        return real(*args, **kwargs)

    monkeypatch.setattr(folder, name, hooked)
    return ran


@pytest.mark.parametrize("step", ["look", "record"])
def test_a_creator_inside_the_gap_of_another_leaves_one_whole_index(spot, monkeypatch, step):
    first, second = spot.open(), spot.open()

    def meanwhile():
        with monkeypatch.context() as patch:
            # The second one does not see what the first one holds: the lock of a
            # folder each of them mounts, a lease that has run out by its clock.
            patch.setattr(fcntl, "flock", lambda *args: None)
            patch.setattr(leases.Lease, "_in_force", lambda self, held: False)
            second.create_index("t")
        # And it has stored an event under its own index before the first goes on.
        assert second.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}

    ran = inside(monkeypatch, first, step, meanwhile)
    first.create_index("t")              # no error for the one that was too late
    assert ran
    uid = second.index_uid("t")
    assert first.index_uid("t") == uid and spot.open().index_uid("t") == uid, \
        "the two creators do not have the same index"
    assert first.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    assert second.ingest("t", [event(3)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["1", "2", "3"]
    assert spot.records() and all(name.endswith(uid) for name in spot.records()), \
        "a commit record of the creator that was too late is left: %r" % (spot.records(),)
    assert spot.open().compact("t") >= 0 and ids(spot.open()) == ["1", "2", "3"]


@pytest.mark.parametrize("step", ["look", "record"])
def test_a_creator_that_was_too_late_is_told_so_only_when_it_asked(spot, monkeypatch, step):
    """`exist_ok=False` asks to be told when the index is there, and it is."""
    from trailgrep.engine import EngineError

    first, second = spot.open(), spot.open()

    def meanwhile():
        with monkeypatch.context() as patch:
            patch.setattr(fcntl, "flock", lambda *args: None)
            patch.setattr(leases.Lease, "_in_force", lambda self, held: False)
            second.create_index("t")

    inside(monkeypatch, first, step, meanwhile)
    with pytest.raises(EngineError) as told:
        first.create_index("t", exist_ok=False)
    assert told.value.status == 400 and "already exists" in str(told.value)
    assert second.ingest("t", [event(1)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["1"] and first.index_uid("t") == second.index_uid("t")


#: What a second process does: it does not see the lock of the first one, creates the
#: index, stores an event and says which index it has.
CHILD = """
import fcntl, sys
fcntl.flock = lambda *args: None
from trailgrep.engine.chunk.engine import ChunkEngine
engine = ChunkEngine(sys.argv[1], scan_workers=0)
engine.create_index("t")
done = engine.ingest("t", [{"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
                            "_id": "1", "n": 1}])
assert done == {"ingested": 1, "rejected": 0}, done
print(engine.index_uid("t"))
"""


@pytest.mark.parametrize("step", ["look", "record"])
def test_a_second_process_inside_the_gap_leaves_one_whole_index(tmp_path, monkeypatch, step):
    spot = Spot(tmp_path, "folder")
    first, seen = spot.open(), []

    def meanwhile():
        done = subprocess.run([sys.executable, "-c", CHILD, str(tmp_path / "chunks")],
                              env=dict(os.environ, PYTHONPATH=SRC), capture_output=True,
                              text=True, timeout=120)
        assert done.returncode == 0, done.stderr
        seen.append(done.stdout.strip())

    inside(monkeypatch, first, step, meanwhile)
    first.create_index("t")
    assert seen and first.index_uid("t") == seen[0], \
        "the index is not the one the second process made and stored an event in"
    assert first.ingest("t", [event(2)]) == {"ingested": 1, "rejected": 0}
    assert ids(spot.open()) == ["1", "2"]
    assert all(name.endswith(seen[0]) for name in spot.records())


def test_an_index_that_every_look_denies_is_not_created_over_itself(tmp_path, monkeypatch):
    """The looks of `create_index` are all answered "no such file", and the folder
    does not list the settings either: what is left to keep the index is that its
    settings cannot be replaced by first ones."""
    spot = Spot(tmp_path, "folder")
    writer = spot.open()
    writer.create_index("t")
    for number in (1, 2, 3):
        writer.ingest("t", [event(number)])
    uid = writer.index_uid("t")
    settings = str(tmp_path / "chunks" / "trailgrep-t" / store.META_FILE)
    stat, listdir = os.stat, os.listdir

    def no_stat(path, *args, **kwargs):
        if isinstance(path, (str, os.PathLike)) and os.fspath(path) == settings:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", settings)
        return stat(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "stat", no_stat)
        patch.setattr(os, "listdir", lambda path=".": [
            name for name in listdir(path) if name != store.META_FILE])
        spot.open().create_index("t")    # "make sure it is there", as at every start
    reader = spot.open()
    assert (reader.index_uid("t"), ids(reader)) == (uid, ["1", "2", "3"]), \
        "create_index of an index that holds 3 events left another one"
    assert all(name.endswith(uid) for name in spot.records())
