"""Readers and writers of one lookup table at the same time, in one process and in two.

Nothing here waits for time to pass or hopes for a lucky schedule. Every interleaving is
forced at the exact step:

- a slow reader is a store whose look at the metadata is followed, before it opens the
  file the metadata names, by what another store on the same directory does
  (`after_each_look`);
- a writer is stopped where one of its files is put in place (`at_replace`), or while
  it reads the upload (`Upload`);
- whoever runs beside a writer that is in the middle of its write is a thread, or a
  second process, that has finished or has come to the lock of the store before the
  writer goes on (`beside`, `beside_in_a_process`);
- a writer that waits for the lock does so by a clock that the test moves
  (`a_clock_that_only_waiting_moves`): thirty seconds of waiting take no time.
"""

import ast
import hashlib
import json
import os
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

from enrich_mmdb_writer import build
from trailgrep.connections import feeds as feed_views
from trailgrep.enrich import tables
from trailgrep.enrich.tables import LookupTableError, LookupTableStore, TableHandle
from trailgrep.enrich.threatintel import Feed, Response, is_due, refresh
from trailgrep.ingest.transforms import apply_steps, compile_steps

fcntl = pytest.importorskip("fcntl")

NOW = "2026-12-20T10:00:00Z"
SRC = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(tables.__file__))))


def content(number, kind="csv"):
    """A table of 200 rows that all hold `number`."""
    if kind == "mmdb":
        return build({"198.51.100.0/24": {"value": str(number)}}, ip_version=4)
    if kind == "jsonl":
        return "".join('{"key": "k%d", "value": "%d"}\n' % (index, number)
                       for index in range(200)).encode("ascii")
    return ("key,value\n" + "".join("k%d,%d\n" % (index, number)
                                    for index in range(200))).encode("ascii")


def values(rows):
    return sorted({row["value"] for row in rows})


def version(data):
    return hashlib.sha256(data).hexdigest()[:16]


#: The longest the lock of the store may be waited for. Where a test has one writer
#: wait for another, it is the test that says when the other goes on: a machine that
#: is slow must not turn that into "not in time".
LONGEST = "3600"


@pytest.fixture(autouse=True)
def the_longest_wait_for_the_lock(monkeypatch):
    monkeypatch.setattr(tables, "LOCK_WAIT_SECONDS", float(LONGEST), raising=False)


@pytest.fixture
def store(tmp_path):
    return LookupTableStore(tmp_path / "tables")


@pytest.fixture
def other(store):
    """Another program's view of the same directory."""
    return LookupTableStore(store.root)


def folder_of(store, name="t"):
    return os.path.join(store.root, name)


def meta_of(store, name="t"):
    with open(os.path.join(folder_of(store, name), "meta.json"), encoding="utf-8") as handle:
        return json.load(handle)


def files_of(store, name="t"):
    return sorted(os.listdir(folder_of(store, name)))


def check_whole(store, name="t"):
    """The table is whole: the metadata names a file that is there and holds what the
    metadata says, and the file it names as the one before is there too. Returns the
    metadata."""
    meta = meta_of(store, name)
    with open(os.path.join(folder_of(store, name), "data-%s.%s" % (meta["version"],
                                                                   meta["kind"])), "rb") as handle:
        assert hashlib.sha256(handle.read()).hexdigest() == meta["checksum"]
    if meta.get("previous_version"):
        assert "data-%s.%s" % (meta["previous_version"], meta["previous_kind"]) \
            in files_of(store, name)
    fresh = LookupTableStore(store.root)
    assert fresh.get(name).info.version == meta["version"]
    return meta


def after_each_look(monkeypatch, store, actions):
    """Make `store` a slow reader. Each time it has read a table's metadata, and before
    it opens the file that the metadata names, the next of `actions` runs. Returns the
    actions that have not run yet, and the looks it has taken."""
    real = store._read_meta
    waiting = list(actions)
    looks = []

    def read_meta(name):
        looks.append(name)
        found = real(name)
        if waiting:
            waiting.pop(0)()
        return found

    monkeypatch.setattr(store, "_read_meta", read_meta)
    return waiting, looks


def at_replace(monkeypatch, target, when, action):
    """Run `action` once, in this thread's writer, when it puts a file in place whose
    name starts with `target` (`data-` or `meta.json`): `before` or `after` the rename."""
    real = os.replace
    owner = threading.current_thread()
    fired = []

    def replace(source, destination, *args, **kwargs):
        mine = threading.current_thread() is owner and not fired \
            and os.path.basename(os.fspath(destination)).startswith(target)
        if mine:
            fired.append(when)
        if mine and when == "before":
            action()
        real(source, destination, *args, **kwargs)
        if mine and when == "after":
            action()

    monkeypatch.setattr(os, "replace", replace)
    return fired


#: Where a writer can be stopped in the middle of its write.
STEPS = {
    "before its data file is in place": ("data-", "before"),
    "after its data file is in place": ("data-", "after"),
    "after its metadata is in place": ("meta.json", "after"),
}


class Upload(object):
    """An upload as an open file. `action` runs when the writer starts to read it: the
    writer has begun, and has not yet put anything in place."""

    def __init__(self, data, action):
        self.data = data
        self.action = action

    def read(self, size=-1):
        if self.action is not None:
            action, self.action = self.action, None
            action()
        data, self.data = self.data, b""
        return data


class beside(object):
    """Run `action` in another thread, beside a writer that is in the middle of its
    write. Making one returns when the action has finished, or has come to the lock of
    the store: where writers go one at a time it cannot get further before the writer in
    the middle is done. `finish()` waits for it and returns what it returned."""

    def __init__(self, monkeypatch, action):
        self.there = threading.Event()
        self.result = {}
        real, real_pause = fcntl.flock, getattr(tables, "_pause", None)

        def pause(seconds):
            # The lock is taken and the writer waits for it to be asked for again.
            if threading.current_thread() is self.thread:
                self.there.set()
            real_pause(seconds)

        def flock(handle, operation):
            # The same for the code that waited inside the system's call.
            if threading.current_thread() is self.thread \
                    and operation & fcntl.LOCK_EX and not operation & fcntl.LOCK_NB:
                self.there.set()
            return real(handle, operation)

        def body():
            try:
                self.result["value"] = action()
            except BaseException as err:  # noqa: BLE001 - reported by finish()
                self.result["error"] = err
            finally:
                self.there.set()

        self.thread = threading.Thread(target=body)
        monkeypatch.setattr(fcntl, "flock", flock)
        monkeypatch.setattr(tables, "_pause", pause, raising=False)
        self.thread.start()
        assert self.there.wait(120), "it neither finished nor came to the lock"

    def finish(self):
        self.thread.join(120)
        assert not self.thread.is_alive(), "it never got the lock"
        if "error" in self.result:
            raise self.result["error"]
        return self.result["value"]


CHILD = r"""
import fcntl, sys
from trailgrep.enrich import tables
real, real_pause = fcntl.flock, getattr(tables, "_pause", None)
said = []
def at_the_lock():
    if not said:
        said.append(True)
        sys.stdout.write("at the lock\n")
        sys.stdout.flush()
def pause(seconds):
    at_the_lock()
    real_pause(seconds)
def flock(handle, operation):
    if operation & fcntl.LOCK_EX and not operation & fcntl.LOCK_NB:
        at_the_lock()
    return real(handle, operation)
fcntl.flock = flock
tables._pause = pause
store = tables.LookupTableStore(sys.argv[1])
action, number = sys.argv[2], sys.argv[3]
try:
    if action == "put":
        rows = "".join("k%d,%s\n" % (index, number) for index in range(200))
        store.put("t", ("key,value\n" + rows).encode("ascii"), now=sys.argv[4])
    else:
        store.delete("t")
    sys.stdout.write("done\n")
except getattr(tables, "LookupTableBusy", ()) as err:
    sys.stdout.write("busy: %s\n" % (err,))
sys.stdout.flush()
"""


class beside_in_a_process(object):
    """As `beside`, with a second process on the same directory: it puts the table that
    holds `number`, or deletes the table. It waits for the lock as long as `wait` says,
    and then says `busy` and why."""

    def __init__(self, root, action, number=0, wait=LONGEST):
        env = dict(os.environ, PYTHONPATH=SRC, PYTHONDONTWRITEBYTECODE="1",
                   TRAILGREP_LOOKUP_LOCK_WAIT_SECONDS=wait)
        self.child = subprocess.Popen(
            [sys.executable, "-B", "-c", CHILD, root, action, str(number), NOW],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, universal_newlines=True)
        self.first = self.child.stdout.readline().strip()
        assert self.first.split(":")[0] in ("at the lock", "done", "busy"), \
            self.child.stderr.read()

    def finish(self, how="done"):
        """Wait for it to end as `how` says. What it printed is in `said`."""
        out, err = self.child.communicate(timeout=120)
        assert self.child.returncode == 0, err
        self.said = (self.first + "\n" + out).strip().splitlines()
        assert self.said[-1].split(":")[0] == how, self.said


# -- a reader against writers ----------------------------------------------------------


@pytest.mark.parametrize("kind", ["csv", "jsonl", "mmdb"])
@pytest.mark.parametrize("rounds", [1, 2, 7])
def test_a_reader_that_is_outrun_again_and_again_still_gets_the_table(
        store, other, monkeypatch, kind, rounds):
    """Between the reader's look at the metadata and its opening of the file, two
    replacements finish, and the file it was about to open is gone. That happens to it
    `rounds` times in a row."""
    other.put("t", content(0, kind))
    number = [0]

    def replace_twice():
        for _ in range(2):
            number[0] += 1
            other.put("t", content(number[0], kind))

    waiting, looks = after_each_look(monkeypatch, store, [replace_twice] * rounds)
    table = store.get("t")
    assert waiting == [] and len(looks) == rounds + 1
    assert values(table.rows()) == [str(2 * rounds)]
    assert table.info.version == version(content(2 * rounds, kind))
    assert store.get("t") is table                    # and it is the one that is kept


def test_every_reading_call_survives_being_outrun(store, other, monkeypatch):
    """The other ways to a table's rows: `rows`, the mapping for queries, a handle, a
    step that is compiled while its table is replaced. Each is a reader that has not
    loaded the table yet, and is outrun twice in a row."""
    other.put("t", content(0))
    number = [0]

    def replace_twice():
        for _ in range(2):
            number[0] += 1
            other.put("t", content(number[0]))

    def slow_reader():
        reader = LookupTableStore(store.root)
        waiting, _ = after_each_look(monkeypatch, reader, [replace_twice] * 2)
        return reader, waiting

    reader, waiting = slow_reader()
    assert values(reader.rows("t")) == ["4"] and waiting == []
    reader, waiting = slow_reader()
    assert values(reader.lookups()["t"]) == ["8"] and waiting == []
    reader, waiting = slow_reader()
    assert values(reader.lookups().get("t")) == ["12"] and waiting == []
    reader, waiting = slow_reader()
    assert values(TableHandle(reader, "t").table().rows()) == ["16"] and waiting == []
    reader, waiting = slow_reader()
    assert values(reader.handle("t").table().rows()) == ["20"] and waiting == []
    reader, waiting = slow_reader()
    steps = compile_steps([{"type": "lookup", "table": "t", "field": "k", "target": "found"}],
                          tables=reader)
    assert waiting == []
    assert apply_steps(steps, {"k": "k7"}, {}) == {"k": "k7", "found": {"value": "24"}}


def test_a_reader_whose_table_is_deleted_under_it_is_told_there_is_no_such_table(
        store, other, monkeypatch):
    other.put("t", content(0))
    waiting, _ = after_each_look(monkeypatch, store, [lambda: other.delete("t")])
    with pytest.raises(LookupTableError, match="no lookup table named 't'"):
        store.get("t")
    assert waiting == []


def test_a_reader_that_is_outrun_and_then_loses_the_table_to_a_delete(
        store, other, monkeypatch):
    """First two replacements, then a delete, each between a look and an open. The table
    is gone, and that is the answer: not that its data file is missing."""
    other.put("t", content(0))

    def replace_twice():
        other.put("t", content(1))
        other.put("t", content(2))

    waiting, looks = after_each_look(monkeypatch, store,
                                     [replace_twice, lambda: other.delete("t")])
    with pytest.raises(LookupTableError, match="no lookup table named 't'"):
        store.rows("t")
    assert waiting == [] and len(looks) == 3


def test_a_reader_gets_the_table_that_was_made_again_after_a_delete(
        store, other, monkeypatch):
    other.put("t", content(0))

    def delete_and_make_again():
        assert other.delete("t") is True
        other.put("t", content(5))

    after_each_look(monkeypatch, store, [delete_and_make_again])
    assert values(store.rows("t")) == ["5"]


def test_the_same_table_put_back_is_not_taken_for_a_lost_file(store, other, monkeypatch):
    """The reader finds its file gone, and before it looks again the very table it first
    saw is put back, at the same time of day: metadata that says the same in every
    field. It is another write of it, and its file is there."""
    other.put("t", content(3), now=NOW)
    other.put("t", content(1), now=NOW)
    first = dict(meta_of(store), commit=None)
    real = store._read_meta
    script = [lambda: (other.put("t", content(2), now=NOW), other.put("t", content(3), now=NOW)),
              lambda: other.put("t", content(1), now=NOW)]
    seen = []

    def read_meta(name):
        if len(seen) == 1:
            script[1]()                     # after the failed open, before the second look
        found = real(name)
        seen.append(dict(found[0], commit=None))
        if len(seen) == 1:
            script[0]()                     # after the first look, before the open
        return found

    monkeypatch.setattr(store, "_read_meta", read_meta)
    assert values(store.rows("t")) == ["1"]
    assert seen == [first, first]           # both looks said the same, word for word


@pytest.mark.parametrize("marked", [True, False])
def test_a_table_whose_file_was_removed_by_hand_says_so_after_two_looks(
        store, other, monkeypatch, marked):
    """`marked` false: metadata as the code before the writer's mark wrote it."""
    other.put("t", content(1))
    other.put("t", content(2))
    if not marked:
        meta = meta_of(store)
        meta.pop("commit", None)
        with open(os.path.join(folder_of(store), "meta.json"), "w", encoding="utf-8") as out:
            json.dump(meta, out, indent=1, sort_keys=True)
    os.remove(other.path("t"))
    waiting, looks = after_each_look(monkeypatch, store, [])
    for call in (store.get, store.rows, lambda name: store.lookups()[name]):
        del looks[:]
        with pytest.raises((LookupTableError, KeyError)) as caught:
            call("t")
        assert len(looks) == 2                              # and not a third
        if not isinstance(caught.value, KeyError):
            assert "lookup table t: its data file is missing" in str(caught.value)
    # An upload repairs it.
    other.put("t", content(3))
    assert values(store.rows("t")) == ["3"]


def test_open_gives_the_metadata_and_the_file_of_one_version(store, other, monkeypatch):
    other.put("t", content(0))

    def replace_twice():
        other.put("t", content(1))
        other.put("t", content(2))

    waiting, _ = after_each_look(monkeypatch, store, [replace_twice, replace_twice])
    info, handle = store.open("t")
    with handle:
        # Whatever happens to the table now, the open file is still the whole of it.
        other.put("t", content(8))
        other.put("t", content(9))
        other.delete("t")
        data = handle.read()
    assert waiting == []
    assert hashlib.sha256(data).hexdigest() == info.checksum and data == content(2)
    with pytest.raises(LookupTableError, match="no lookup table named 't'"):
        store.open("t")


# -- what a reader keeps ---------------------------------------------------------------


def set_back(path, stat):
    """Give a file the times of an earlier one, as a file system whose clock ticks once
    a second gives to two writes within one second."""
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))


def test_a_replacement_within_one_tick_of_the_clock_is_seen(store, other):
    """Two writes of the metadata with the same time and the same size: the reader of
    another program must still see the second."""
    path = os.path.join(folder_of(store), "meta.json")
    other.put("t", content(0), now=NOW)
    other.put("t", content(1), now=NOW)
    assert values(store.rows("t")) == ["1"]
    before = os.stat(path)
    other.put("t", content(2), now=NOW)
    set_back(path, before)
    after = os.stat(path)
    assert (after.st_mtime_ns, after.st_size) == (before.st_mtime_ns, before.st_size)
    assert values(store.rows("t")) == ["2"]
    assert store.get("t").info.version == version(content(2))


@pytest.mark.parametrize("one_tick", [False, True])
def test_a_slow_reader_does_not_leave_an_old_table_behind_for_the_next(
        store, other, monkeypatch, one_tick):
    """A reader has read the old file and has not yet kept the table when the table is
    replaced. What it keeps then is the old table. The next reader must get the new
    one, also when both writes of the metadata have the same time and size."""
    path = os.path.join(folder_of(store), "meta.json")
    other.put("t", content(0), now=NOW)
    other.put("t", content(1), now=NOW)
    real = tables.read_csv
    fired = []

    def read_csv(handle, name):
        found = real(handle, name)
        if not fired:
            fired.append(True)
            before = os.stat(path)
            store.put("t", content(2), now=NOW)     # this store's own put: it lets go of
            if one_tick:                            # what it keeps, and the reader puts
                set_back(path, before)              # the old table back afterwards
        return found

    monkeypatch.setattr(tables, "read_csv", read_csv)
    assert values(store.rows("t")) == ["1"]         # the slow reader: the table it read
    assert fired == [True]
    assert values(store.rows("t")) == ["2"]
    assert values(store.rows("t")) == ["2"]
    assert store.get("t") is store.get("t")


# -- a writer against a writer ---------------------------------------------------------


@pytest.mark.parametrize("step", sorted(STEPS))
def test_two_writers_leave_a_whole_table(store, other, monkeypatch, step):
    """One writer is stopped in the middle of its write, and another one puts another
    table. Afterwards the metadata names a file that is there, and the table before the
    current one is the other writer's: nothing either of them put is lost from view."""
    store.put("t", content(1), now=NOW)
    store.put("t", content(2), now=NOW)
    second = []
    at_replace(monkeypatch, STEPS[step][0], STEPS[step][1], lambda: second.append(
        beside(monkeypatch, lambda: other.put("t", content(4), now=NOW))))
    assert store.put("t", content(3), now=NOW).version == version(content(3))
    assert second[0].finish().version == version(content(4))
    meta = check_whole(store)
    assert {meta["version"], meta.get("previous_version")} == {version(content(3)),
                                                                version(content(4))}
    assert values(store.rows("t")) == values(other.rows("t")) \
        == ["3" if meta["version"] == version(content(3)) else "4"]
    assert files_of(store) == sorted(["meta.json", "data-%s.csv" % version(content(3)),
                                      "data-%s.csv" % version(content(4))])


@pytest.mark.parametrize("step", sorted(STEPS))
def test_two_writers_in_two_processes_leave_a_whole_table(store, monkeypatch, step):
    store.put("t", content(1), now=NOW)
    store.put("t", content(2), now=NOW)
    second = []
    at_replace(monkeypatch, STEPS[step][0], STEPS[step][1], lambda: second.append(
        beside_in_a_process(store.root, "put", 4)))
    assert store.put("t", content(3), now=NOW).version == version(content(3))
    second[0].finish()
    meta = check_whole(store)
    assert {meta["version"], meta.get("previous_version")} == {version(content(3)),
                                                                version(content(4))}
    assert values(store.rows("t")) == ["3" if meta["version"] == version(content(3)) else "4"]


def test_the_same_table_put_again_beside_another_writer(store, other, monkeypatch):
    """The table that was there two versions ago is put again while another writer is
    in the middle of putting a third one."""
    store.put("t", content(1), now=NOW)
    store.put("t", content(2), now=NOW)
    second = []
    at_replace(monkeypatch, "data-", "after", lambda: second.append(
        beside(monkeypatch, lambda: other.put("t", content(1), now=NOW))))
    store.put("t", content(3), now=NOW)
    second[0].finish()
    meta = check_whole(store)
    assert {meta["version"], meta.get("previous_version")} == {version(content(1)),
                                                                version(content(3))}


def test_a_writer_keeps_the_options_of_the_table_it_replaces(store, other):
    """Two uploads are under way at once. The one that is put in place second replaces
    the table of the first, and it is that table's options it keeps and that table it
    names as the one before: not those of the table that was there when it began."""
    store.put("t", content(1), key_column="key", key_type="exact", description="one",
              now=NOW)
    info = store.put("t", Upload(content(3), lambda: other.put(
        "t", content(2), key_column="value", key_type="ci", description="two", now=NOW)),
        now=NOW)
    assert (info.key_column, info.key_type, info.description) == ("value", "ci", "two")
    meta = check_whole(store)
    assert (meta["version"], meta["previous_version"]) == (version(content(3)),
                                                           version(content(2)))


def test_the_same_content_put_again_keeps_the_file_before(store):
    """Putting the bytes the table already has changes nothing on disk but the time: the
    file before stays, for a reader that is about to open it and for a rollback."""
    names = []
    for number in (1, 2, 3):
        store.put("t", content(number))
        names.append(os.path.basename(store.path("t")))
    assert files_of(store) == sorted(["meta.json", names[1], names[2]])
    info = store.put("t", content(3), now="2026-12-21T00:00:00Z")
    assert info.updated == "2026-12-21T00:00:00.000Z"
    assert files_of(store) == sorted(["meta.json", names[1], names[2]])
    assert check_whole(store)["previous_version"] == version(content(2))
    store.put("t", content(3))
    store.put("t", content(3))
    assert files_of(store) == sorted(["meta.json", names[1], names[2]])


# -- a slow writer, a dead writer ------------------------------------------------------


def uploads(store, name="t"):
    return [entry for entry in files_of(store, name) if entry.startswith("tmp-")]


def test_the_upload_of_a_slow_writer_is_not_cleaned_away(store, other):
    """A writer's copy of its upload looks two hours old when another writer cleans the
    folder. The writer is alive, and its copy stays."""
    store.put("t", content(1))

    def another_put_cleans_up():
        (mine,) = uploads(store)
        path = os.path.join(folder_of(store), mine)
        old = os.stat(path).st_mtime - 7200
        os.utime(path, (old, old))
        other.put("t", content(2))
        assert uploads(store) == [mine]

    info = store.put("t", Upload(content(3), another_put_cleans_up))
    assert info.version == version(content(3)) and values(store.rows("t")) == ["3"]
    assert check_whole(store)["previous_version"] == version(content(2))
    assert uploads(store) == []


def looking_two_hours_old(store):
    """Make the copy of the one upload that is under way look two hours old, and put a
    copy that a dead writer left beside it. Returns the name of the first."""
    (mine,) = [entry for entry in uploads(store) if not entry.startswith("tmp-1-")]
    path = os.path.join(folder_of(store), mine)
    old = os.stat(path).st_mtime - 7200
    os.utime(path, (old, old))
    left_behind(store, {"tmp-1-dead": 7200})
    return mine


def test_the_upload_of_a_slow_writer_is_not_cleaned_away_by_another_process(store):
    """The same when the folder is cleaned by a writer in another process. All it knows
    of this writer is the lock on the copy: it takes away what a dead writer left, and
    leaves the copy of the one that is alive."""
    store.put("t", content(1), now=NOW)

    def a_put_in_another_process_cleans_up():
        mine = looking_two_hours_old(store)
        beside_in_a_process(store.root, "put", 2).finish()
        assert uploads(store) == [mine]

    info = store.put("t", Upload(content(3), a_put_in_another_process_cleans_up), now=NOW)
    assert info.version == version(content(3)) and values(store.rows("t")) == ["3"]
    assert check_whole(store)["previous_version"] == version(content(2))
    assert uploads(store) == []


def test_a_delete_in_another_process_leaves_an_upload_that_is_under_way_alone(store):
    store.put("t", content(1), key_type="ci", description="one")

    def the_table_is_deleted_by_another_process():
        mine = looking_two_hours_old(store)
        beside_in_a_process(store.root, "delete").finish()
        assert files_of(store) == [mine]

    info = store.put("t", Upload(content(2), the_table_is_deleted_by_another_process))
    assert (info.version, info.key_type, info.description) == (version(content(2)), "exact", "")
    assert "previous_version" not in check_whole(store)
    assert files_of(store) == ["data-%s.csv" % version(content(2)), "meta.json"]


@pytest.mark.parametrize("locks", ["of the process", "none"])
def test_the_writers_of_one_process_know_each_other_without_a_lock(store, tmp_path,
                                                                    monkeypatch, locks):
    """On some file systems a lock belongs to the process and not to the open file: a
    second thread that asks for it is granted it, and gives the lock of the first up
    when it closes the file. On some systems there are no locks. Neither tells a
    writer that the copy of an upload belongs to another thread of its own process.
    It knows that without a lock and does not open the copy, however the folder is
    spelled: a clean-up and a delete beside an upload that is under way leave it
    alone, and still take away what a dead writer left."""
    if locks == "none":
        monkeypatch.setattr(tables, "fcntl", None, raising=False)
    else:
        monkeypatch.setattr(fcntl, "flock", lambda handle, operation: None)
    opened = []

    def spy(path, mode="r", *args, **kwargs):
        if "+" in mode and os.path.basename(os.fspath(path)).startswith("tmp-"):
            opened.append(os.path.basename(os.fspath(path)))
        return open(path, mode, *args, **kwargs)

    monkeypatch.setattr(tables, "open", spy, raising=False)
    os.symlink(store.root, str(tmp_path / "by another name"))
    other = LookupTableStore(str(tmp_path / "by another name"))
    store.put("t", content(1))

    def a_clean_up_and_a_delete():
        mine = looking_two_hours_old(store)
        other.put("t", content(2))
        assert uploads(store) == [mine]
        left_behind(store, {"tmp-1-dead": 7200})
        assert other.delete("t") is True
        assert files_of(store) == [mine]

    info = store.put("t", Upload(content(3), a_clean_up_and_a_delete))
    assert info.version == version(content(3)) and values(other.rows("t")) == ["3"]
    assert "previous_version" not in check_whole(store) and uploads(store) == []
    # Only what the dead writer left was asked about, where there is something to ask.
    assert opened == ([] if locks == "none" else ["tmp-1-dead", "tmp-1-dead"])
    assert tables._UPLOADS == {}


def test_a_copy_that_a_process_inherited_is_not_its_own(store, monkeypatch):
    """A process that was forked while its parent was writing knows the parent's copy
    by name. It is the parent's: the child asks about it as about any other."""
    store.put("t", content(1))
    left_behind(store, {"tmp-1-inherited": 0})
    path = os.path.join(folder_of(store), "tmp-1-inherited")
    monkeypatch.setitem(tables._UPLOADS, os.path.realpath(path), os.getpid() + 1)
    assert store._abandoned(path, None) is True
    monkeypatch.setitem(tables._UPLOADS, os.path.realpath(path), os.getpid())
    assert store._abandoned(path, None) is False


def test_what_a_dead_writer_left_is_cleaned_away_after_an_hour(store):
    store.put("t", content(1))
    folder = folder_of(store)
    for name, age in (("tmp-1-dead", 7200), ("tmp-1-young", 60), ("meta-1-dead.tmp", 7200),
                      ("meta-1-young.tmp", 60)):
        path = os.path.join(folder, name)
        with open(path, "wb") as out:
            out.write(b"left behind")
        then = os.stat(path).st_mtime - age
        os.utime(path, (then, then))
    store.put("t", content(2))
    assert files_of(store) == sorted([
        "meta.json", "data-%s.csv" % version(content(1)), "data-%s.csv" % version(content(2)),
        "tmp-1-young", "meta-1-young.tmp"])
    # A delete takes what no writer holds, whatever its age.
    assert store.delete("t") is True
    assert not os.path.exists(folder)


def left_behind(store, ages):
    """Files as writers that died left them in the table's folder: `{name: seconds
    since the file was last written}`."""
    for name, age in ages.items():
        path = os.path.join(folder_of(store), name)
        with open(path, "wb") as out:
            out.write(b"left behind")
        then = os.stat(path).st_mtime - age
        os.utime(path, (then, then))


def test_the_time_after_which_a_writer_is_taken_for_dead_is_a_setting(store, other,
                                                                     monkeypatch):
    """With the setting at two minutes, what nobody holds and was last written three
    minutes ago is cleaned away, and what was written one minute ago stays. A writer
    that is alive is not judged by the time at all."""
    monkeypatch.setattr(tables, "WRITER_SILENT_SECONDS", 120.0, raising=False)
    store.put("t", content(1))
    left_behind(store, {"tmp-1-dead": 180, "tmp-1-young": 60, "meta-1-dead.tmp": 180,
                        "meta-1-young.tmp": 60})

    def another_put_cleans_up():
        (mine,) = [entry for entry in uploads(store) if not entry.startswith("tmp-1-")]
        path = os.path.join(folder_of(store), mine)
        old = os.stat(path).st_mtime - 180
        os.utime(path, (old, old))
        other.put("t", content(2))
        assert sorted(uploads(store)) == sorted([mine, "tmp-1-young"])

    store.put("t", Upload(content(3), another_put_cleans_up))
    assert files_of(store) == sorted([
        "meta.json", "data-%s.csv" % version(content(2)), "data-%s.csv" % version(content(3)),
        "tmp-1-young", "meta-1-young.tmp"])
    # With the setting as it comes, an hour: three minutes are nothing.
    monkeypatch.setattr(tables, "WRITER_SILENT_SECONDS", 3600.0)
    left_behind(store, {"tmp-1-dead": 180, "meta-1-dead.tmp": 180})
    store.put("t", content(4))
    assert {"tmp-1-dead", "meta-1-dead.tmp"} <= set(files_of(store))


def test_the_silence_of_a_writer_is_a_setting_with_a_range(monkeypatch):
    variable = "TRAILGREP_LOOKUP_WRITER_SILENT_SECONDS"
    assert tables.WRITER_SILENT_VARIABLE == variable

    def read(text):
        if text is None:
            monkeypatch.delenv(variable, raising=False)
        else:
            monkeypatch.setenv(variable, text)
        return tables._seconds(variable, tables.DEFAULT_WRITER_SILENT_SECONDS,
                               tables.WRITER_SILENT_LEAST, tables.WRITER_SILENT_MOST)

    assert [read(text) for text in (None, "", "900", "5", "0", "-1", "1e9", "later", "nan")] \
        == [3600.0, 3600.0, 900.0, 60.0, 60.0, 60.0, 2592000.0, 3600.0, 3600.0]
    # The program reads it when it starts, and keeps it within its range.
    for text, kept in (("900", "900.0"), ("5", "60.0")):
        child = subprocess.run(
            [sys.executable, "-B", "-c",
             "from trailgrep.enrich import tables; print(tables.WRITER_SILENT_SECONDS)"],
            env=dict(os.environ, PYTHONPATH=SRC, PYTHONDONTWRITEBYTECODE="1",
                     **{variable: text}),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
            timeout=120)
        assert child.stdout.strip() == kept, child.stderr


def test_a_write_that_fails_in_the_middle_leaves_the_table_and_the_lock_as_they_were(
        store, other, monkeypatch):
    """The disk is full when the metadata is to be switched: the data file is in place
    and nothing names it. The table that was there is untouched, nothing temporary is
    left, the next writer is not kept out, and it clears the file away."""
    store.put("t", content(1))
    store.put("t", content(2))
    real = os.replace
    failed = []

    def replace(source, destination, *args, **kwargs):
        if not failed and os.path.basename(os.fspath(destination)) == "meta.json":
            failed.append(True)
            raise OSError(28, "No space left on device")
        real(source, destination, *args, **kwargs)

    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(OSError, match="No space left"):
        store.put("t", content(3))
    assert failed == [True]
    assert check_whole(store)["version"] == version(content(2))
    assert values(other.rows("t")) == ["2"]
    assert files_of(store) == sorted(["meta.json"] + ["data-%s.csv" % version(content(number))
                                                      for number in (1, 2, 3)])
    assert other.put("t", content(4)).version == version(content(4))
    assert files_of(store) == sorted(["meta.json", "data-%s.csv" % version(content(2)),
                                      "data-%s.csv" % version(content(4))])


def test_a_directory_written_before_there_was_a_lock_is_read_and_written(store, other):
    """Tables as the code before wrote them: no lock file beside them, no mark in the
    metadata."""
    store.put("t", content(1), key_type="ci", description="old")
    store.put("t", content(2))
    lock = os.path.join(store.root, ".lock")
    if os.path.exists(lock):
        os.remove(lock)
    meta = meta_of(store)
    meta.pop("commit", None)
    with open(os.path.join(folder_of(store), "meta.json"), "w", encoding="utf-8") as out:
        json.dump(meta, out, indent=1, sort_keys=True)
    assert values(other.rows("t")) == ["2"] and other.info("t").description == "old"
    assert [info.name for info in other.list()] == ["t"]
    info = other.put("t", content(3))
    assert (info.key_type, info.description) == ("ci", "old")
    assert check_whole(store)["previous_version"] == version(content(2))
    assert other.delete("t") is True and other.list() == []


def test_a_folder_that_refuses_the_lock_refuses_the_write_and_says_so(store, other,
                                                                     monkeypatch):
    """A mount whose files cannot be locked although the system has locks: the turn of
    a writer cannot be kept there, so nothing is written. Reading needs no lock."""
    store.put("t", content(1), description="one")
    before = files_of(store)
    real = fcntl.flock

    def flock(handle, operation):
        if operation & fcntl.LOCK_EX:
            raise OSError(77, "No locks available")
        return real(handle, operation)

    monkeypatch.setattr(fcntl, "flock", flock)
    for change in (lambda: store.put("t", content(2)), lambda: store.delete("t"),
                   lambda: store.update("t", description="two"),
                   lambda: store.put("new", content(3))):
        with pytest.raises(OSError, match="cannot lock the folder .*No locks available"):
            change()
    assert files_of(store) == before and not store.exists("new")
    assert values(other.rows("t")) == ["1"] and check_whole(store)["description"] == "one"
    monkeypatch.setattr(fcntl, "flock", real)
    assert store.put("t", content(2)).description == "one"


def test_where_files_cannot_be_locked_the_store_still_works(store, other, monkeypatch):
    """A system without file locks: the lock of the process is all there is."""
    monkeypatch.setattr(tables, "fcntl", None, raising=False)
    assert store.put("t", content(1), description="one").rows == 200
    assert store.put("t", Upload(content(2), lambda: other.put("t", content(5)))).rows == 200
    meta = check_whole(store)
    assert (meta["version"], meta["previous_version"]) == (version(content(2)),
                                                           version(content(5)))
    assert values(other.rows("t")) == ["2"] and uploads(store) == []
    assert store.delete("t") is True and store.delete("t") is False
    assert not os.path.exists(folder_of(store))


# -- a delete against a writer ---------------------------------------------------------


def test_a_delete_while_an_upload_is_under_way_leaves_the_upload_alone(store, other):
    """The table is deleted while a writer is still copying its upload. The writer is
    not harmed: its table is there afterwards, as if it had come after the delete."""
    store.put("t", content(1), key_type="ci", description="one")
    deleted = []
    info = store.put("t", Upload(content(2), lambda: deleted.append(other.delete("t"))))
    assert deleted == [True]
    assert info.version == version(content(2))
    assert (info.key_type, info.description) == ("exact", "")      # nothing was there
    meta = check_whole(store)
    assert "previous_version" not in meta
    assert files_of(store) == ["data-%s.csv" % version(content(2)), "meta.json"]
    assert values(other.rows("t")) == ["2"]


@pytest.mark.parametrize("step", sorted(STEPS))
@pytest.mark.parametrize("process", [False, True])
def test_a_delete_beside_a_writer_in_the_middle_of_its_write(store, other, monkeypatch, step,
                                                             process):
    """Neither fails, and what is left is a whole table or none: never metadata without
    its file."""
    store.put("t", content(1), now=NOW)
    store.put("t", content(2), now=NOW)
    second = []
    at_replace(monkeypatch, STEPS[step][0], STEPS[step][1], lambda: second.append(
        beside_in_a_process(store.root, "delete") if process
        else beside(monkeypatch, lambda: other.delete("t"))))
    assert store.put("t", content(3), now=NOW).version == version(content(3))
    assert second[0].finish() in (None, True)
    if store.exists("t"):
        # The delete came first; the writer made the table anew.
        meta = check_whole(store)
        assert meta["version"] == version(content(3)) and "previous_version" not in meta
        assert files_of(store) == ["data-%s.csv" % version(content(3)), "meta.json"]
    else:
        assert not os.path.exists(folder_of(store))
        with pytest.raises(LookupTableError, match="no lookup table named 't'"):
            other.get("t")
    assert store.put("t", content(5)).rows == 200 and values(other.rows("t")) == ["5"]


def test_delete_of_a_table_that_is_not_there_makes_nothing(store, tmp_path):
    assert store.delete("t") is False
    assert not os.path.exists(store.root)
    store.put("a", content(1))
    assert store.delete("t") is False and store.delete("a") is True
    assert store.delete("a") is False
    assert [entry for entry in os.listdir(store.root) if not entry.startswith(".")] == []
    assert store.list() == []


# -- a change that was made from the table that was read --------------------------------


def test_put_replaces_only_the_table_the_change_was_made_from(store, other):
    """A writer that read the table and made its new content from it says which table
    that was. When another writer was faster, nothing is written over what it put."""
    first = store.put("t", content(1), description="one")
    second = store.put("t", content(2), replaces=first.version)
    assert second.version == version(content(2))
    other.put("t", content(3))                          # another writer was faster
    before = files_of(store)
    for stale in (first.version, second.version, None, "", "no such version"):
        with pytest.raises(LookupTableError, match="not the table this change was made from"):
            store.put("t", content(4), replaces=stale)
    assert files_of(store) == before and values(other.rows("t")) == ["3"]
    assert check_whole(store)["description"] == "one"
    assert store.put("t", content(4), replaces=version(content(3))).rows == 200
    # A table that must not be there yet, and one that must.
    assert store.put("new", content(1), replaces=None).rows == 200
    with pytest.raises(LookupTableError, match="not the table this change was made from"):
        store.put("nope", content(1), replaces=first.version)
    assert not store.exists("nope") and [info.name for info in store.list()] == ["new", "t"]
    store.delete("new")
    assert store.put("new", content(2), replaces=None).version == version(content(2))


def test_a_change_made_from_a_table_that_is_replaced_while_it_is_uploaded(store, other):
    """The table is replaced while the writer copies its upload, after it had read the
    table: the look that decides is the one made when the write takes its turn."""
    read = store.put("t", content(1))
    with pytest.raises(LookupTableError, match="not the table this change was made from"):
        store.put("t", Upload(content(3), lambda: other.put("t", content(2))),
                  replaces=read.version)
    meta = check_whole(store)
    assert (meta["version"], meta["previous_version"]) == (version(content(2)),
                                                           version(content(1)))
    assert uploads(store) == [] and values(store.rows("t")) == ["2"]


def test_the_file_layer_knows_nothing_of_the_service_above_it():
    """The lookups service calls the store with the gate of a table held. The store
    takes its own lock inside and never calls up, so the two locks are always taken in
    one order."""
    with open(tables.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.append("%s%s" % ("." * node.level, node.module or ""))
    assert imported and not [name for name in imported if "lookups" in name
                             or name.startswith("trailgrep.") and name != "trailgrep.core"]


# -- options without content -----------------------------------------------------------


def test_update_changes_options_and_leaves_the_content(store, other):
    first = store.put("t", content(1), description="one", now=NOW)
    held = other.get("t")
    info = store.update("t", key_column="value", key_type="ci", description="two")
    assert (info.key_column, info.key_type, info.description) == ("value", "ci", "two")
    assert (info.version, info.updated, info.rows) == (first.version, first.updated, 200)
    assert other.info("t").to_dict() == info.to_dict()
    assert other.get("t") is not held and other.get("t").lookup("1")["key"] == "k0"
    assert store.update("t").to_dict() == info.to_dict()            # nothing to change
    for options, message in (({"key_column": "nope"}, "has no column 'nope'"),
                             ({"key_type": "fuzzy"}, "unknown key type 'fuzzy'"),
                             ({"key_column": "nope", "description": "three"}, "no column")):
        with pytest.raises(LookupTableError, match=message):
            store.update("t", **options)
    assert other.info("t").to_dict() == info.to_dict()              # a refusal changes nothing
    with pytest.raises(LookupTableError, match="no lookup table named 'nope'"):
        store.update("nope", description="x")
    assert not os.path.exists(folder_of(store, "nope"))
    assert files_of(store) == ["data-%s.csv" % first.version, "meta.json"]
    assert store.update("t", description="").description == ""     # as `put`: "" is a value
    assert other.get("t").info.key_type == "ci"


@pytest.mark.parametrize("step", sorted(STEPS))
def test_update_beside_a_writer_does_not_bring_the_old_table_back(store, other, monkeypatch,
                                                                  step):
    """A change of options reads the metadata and writes it again. Beside a writer in the
    middle of its write it must not write back the metadata of the table before."""
    store.put("t", content(1), description="one", now=NOW)
    store.put("t", content(2), now=NOW)
    second = []
    at_replace(monkeypatch, STEPS[step][0], STEPS[step][1], lambda: second.append(
        beside(monkeypatch, lambda: other.update("t", description="two"))))
    store.put("t", content(3), now=NOW)
    assert second[0].finish().description == "two"
    meta = check_whole(store)
    assert (meta["version"], meta["previous_version"], meta["description"]) == (
        version(content(3)), version(content(2)), "two")
    assert values(other.rows("t")) == ["3"]


# -- the mapping for queries -----------------------------------------------------------


def test_the_mapping_leaves_out_a_table_deleted_while_it_is_listed(store, other):
    store.put("a", content(1))
    store.put("b", content(2))
    store.put("c", content(3))
    items = store.lookups().items()
    assert next(items)[0] == "a"
    other.delete("b")
    assert [(name, values(rows)) for name, rows in items] == [("c", ["3"])]
    # A table that is there and cannot be read is not passed over in silence.
    os.remove(store.path("c"))
    with pytest.raises(KeyError):
        dict(LookupTableStore(store.root).lookups().items())


# -- a threat feed whose table is deleted while it is refreshed --------------------------


@pytest.mark.parametrize("look", [1, 2])
def test_a_feed_refresh_survives_the_delete_of_its_table(store, other, monkeypatch, look):
    """The table is deleted right after the refresh's first or second look at it. The
    refresh does not fail: it writes the table anew from what the feed lists."""
    feed = Feed("blocklist", "https://feeds.example.com/list.txt", "plain")

    def transport(request):
        return Response(200, b"198.51.100.1\n198.51.100.2\n")

    first = refresh(feed, transport, "2026-12-10T00:00:00Z", store)
    assert (first.added, first.total) == (2, 2)
    waiting, _ = after_each_look(
        monkeypatch, store, [lambda: None] * (look - 1) + [lambda: other.delete("blocklist")])
    again = refresh(feed, transport, "2026-12-11T00:00:00Z", store)
    assert waiting == [] and again.total == 2 and again.changed
    assert sorted(row["indicator"] for row in other.rows("blocklist")) == [
        "198.51.100.1", "198.51.100.2"]
    assert check_whole(store, "blocklist")["extra"]["feed"] == "blocklist"
    # The question whether a feed is due is one look too.
    waiting.append(lambda: other.delete("blocklist"))
    assert is_due(feed, store, "2026-12-11T00:00:01Z") in (True, False) and waiting == []
    assert is_due(feed, store, "2026-12-11T00:00:01Z") is True


ROW_BY_HAND = b"203.0.113.77,ip,by hand,2026-12-01T00:00:00.000Z,2026-12-09T00:00:00.000Z,,\n"


def test_a_feed_refresh_does_not_write_over_rows_added_while_it_was_fetched(store, other):
    """The refresh has read the table and is fetching the feed when another writer adds
    a row to the table. The refresh merges the feed into the table that is there when
    it writes, so the row is kept; and it does not fetch the feed a second time."""
    feed = Feed("blocklist", "https://feeds.example.com/list.txt", "plain")
    answers = [b"198.51.100.1\n", b"198.51.100.1\n198.51.100.2\n"]
    asked = []

    def transport(request):
        asked.append(request.url)
        if len(asked) == 2:
            with open(other.path("blocklist"), "rb") as handle:
                other.put("blocklist", handle.read() + ROW_BY_HAND)
        return Response(200, answers[len(asked) - 1])

    refresh(feed, transport, "2026-12-10T00:00:00Z", store)
    again = refresh(feed, transport, "2026-12-11T00:00:00Z", store)
    assert len(asked) == 2
    assert sorted(row["indicator"] for row in other.rows("blocklist")) == [
        "198.51.100.1", "198.51.100.2", "203.0.113.77"]
    assert (again.added, again.updated, again.kept, again.total) == (1, 1, 1, 3)
    assert check_whole(store, "blocklist")["extra"]["feed"] == "blocklist"


def test_a_feed_refresh_starts_from_nothing_when_its_table_is_deleted_while_it_is_fetched(
        store, other):
    feed = Feed("blocklist", "https://feeds.example.com/list.txt", "plain")
    answers = [b"198.51.100.1\n198.51.100.9\n", b"198.51.100.1\n198.51.100.2\n"]
    asked = []

    def transport(request):
        asked.append(request.url)
        if len(asked) == 2:
            assert other.delete("blocklist") is True
        return Response(200, answers[len(asked) - 1])

    refresh(feed, transport, "2026-12-10T00:00:00Z", store)
    again = refresh(feed, transport, "2026-12-11T00:00:00Z", store)
    # What the deleted table held and the feed no longer lists is not brought back.
    assert sorted(row["indicator"] for row in other.rows("blocklist")) == [
        "198.51.100.1", "198.51.100.2"]
    assert (again.added, again.kept, again.total, len(asked)) == (2, 0, 2, 2)
    assert "previous_version" not in check_whole(store, "blocklist")


# -- the API's view of a feed, whose table is deleted while it is shown ------------------


@pytest.mark.parametrize("counted, look", [(True, 1), (False, 1), (False, 2)])
def test_the_view_of_a_feed_survives_the_delete_of_its_table(store, other, monkeypatch,
                                                            counted, look):
    """The list of feeds looks at each feed's table. The table is deleted right after
    that look, or, for a table written before the types were counted, which is read as
    well, right after the look of that read. Nothing fails: the feed is shown with what
    the look found, or as a feed that has no table."""
    feed = Feed("blocklist", "https://feeds.example.com/list.txt", "plain")
    refresh(feed, lambda request: Response(200, b"198.51.100.1\n"), "2026-12-10T00:00:00Z",
            store)
    if not counted:
        extra = {key: value for key, value in store.info("blocklist").extra.items()
                 if key != "by_type"}
        with open(store.path("blocklist"), "rb") as handle:
            store.put("blocklist", handle.read(), extra=extra)

    def facts_by(files):
        return feed_views._table_facts(SimpleNamespace(configured=SimpleNamespace(
            lookup_store=lambda: files, table_written_at=lambda table, written: written)),
            feed)

    assert facts_by(store)["total"] == 1
    reader = LookupTableStore(store.root)
    waiting, _ = after_each_look(
        monkeypatch, reader, [lambda: None] * (look - 1) + [lambda: other.delete("blocklist")])
    facts = facts_by(reader)
    assert waiting == [] and not other.exists("blocklist")
    assert (facts["total"] == 1) if counted else (facts == {})
    assert facts_by(reader) == {} and facts_by(store) == {}


# -- a writer that does not get the lock of the store in time ----------------------------


@pytest.fixture
def no_wait_without_end(monkeypatch):
    """A wait for a lock inside the system's call has no limit. Whoever asks for one
    fails here, at once, and does not hang the test. Gives the tries for a file lock
    that were made."""
    real, tries = fcntl.flock, []

    def flock(handle, operation):
        assert operation & fcntl.LOCK_NB or not operation & fcntl.LOCK_EX, \
            "a lock is waited for without a limit"
        if operation & fcntl.LOCK_EX:
            tries.append(operation)
        return real(handle, operation)

    monkeypatch.setattr(fcntl, "flock", flock)
    return tries


def a_clock_that_only_waiting_moves(monkeypatch):
    """The time by which a wait for the lock is measured stands still, and each pause
    of a waiting writer moves it by what the writer meant to wait: thirty seconds of
    waiting take no time. Returns the pauses."""
    now, pauses = [1000.0], []

    def pause(seconds):
        pauses.append(seconds)
        now[0] += seconds

    monkeypatch.setattr(tables, "_clock", lambda: now[0], raising=False)
    monkeypatch.setattr(tables, "_pause", pause, raising=False)
    return pauses


class a_writer_in_the_middle(object):
    """A writer on a thread of its own that has put its data file in place, holds the
    lock of the store, and stays there until `go_on()`."""

    def __init__(self, monkeypatch, store, data, name="t"):
        self.inside, self.release, self.result = threading.Event(), threading.Event(), {}
        real = os.replace

        def replace(source, destination, *args, **kwargs):
            real(source, destination, *args, **kwargs)
            if threading.current_thread() is self.thread and not self.inside.is_set() \
                    and os.path.basename(os.fspath(destination)).startswith("data-"):
                self.inside.set()
                assert self.release.wait(120), "nobody let the writer go on"

        def body():
            try:
                self.result["value"] = store.put(name, data)
            except BaseException as err:  # noqa: BLE001 - reported by go_on()
                self.result["error"] = err
            finally:
                self.inside.set()

        self.thread = threading.Thread(target=body, daemon=True)
        monkeypatch.setattr(os, "replace", replace)
        self.thread.start()
        assert self.inside.wait(120) and "error" not in self.result, self.result

    def go_on(self):
        self.release.set()
        self.thread.join(120)
        assert not self.thread.is_alive(), "the writer in the middle never finished"
        if "error" in self.result:
            raise self.result["error"]
        return self.result["value"]


@pytest.fixture
def in_the_middle(monkeypatch):
    """Makes writers that stay in the middle of their write; none is left there."""
    made = []

    def make(store, data, name="t"):
        made.append(a_writer_in_the_middle(monkeypatch, store, data, name))
        return made[-1]

    yield make
    for writer in made:
        writer.release.set()
        writer.thread.join(120)


CHANGES = {
    "put": lambda store: store.put("t", content(3)),
    "put of a new table": lambda store: store.put("new", content(3)),
    "update": lambda store: store.update("t", description="two"),
    "delete": lambda store: store.delete("t"),
}


@pytest.mark.parametrize("of_another_process", [False, True])
@pytest.mark.parametrize("change", sorted(CHANGES))
def test_a_writer_that_does_not_get_the_lock_in_time_gives_up_and_changes_nothing(
        store, other, monkeypatch, no_wait_without_end, in_the_middle, change,
        of_another_process):
    """A writer is in the middle of its write and stays there. Whoever else changes a
    table of the directory asks for the lock again and again for as long as the setting
    says, thirty seconds, is then told to try again, and has changed nothing. Once the
    lock is free the same change is made."""
    monkeypatch.setattr(tables, "LOCK_WAIT_SECONDS", 30.0, raising=False)
    store.put("t", content(1), description="one")
    held = in_the_middle(store, content(2))
    before = (files_of(store), sorted(os.listdir(store.root)), meta_of(store))
    pauses = a_clock_that_only_waiting_moves(monkeypatch)
    del no_wait_without_end[:]
    with monkeypatch.context() as patch:
        if of_another_process:
            # What a writer of another process has: a lock of its own process, which is
            # free, and the lock file, which is taken.
            patch.setattr(tables, "_guard", lambda root: threading.Lock(), raising=False)
        with pytest.raises(LookupTableError) as refused:
            CHANGES[change](other)
    assert type(refused.value).__name__ == "LookupTableBusy"
    told = str(refused.value)
    assert "try again" in told and "nothing was changed" in told
    assert "30 seconds (TRAILGREP_LOOKUP_LOCK_WAIT_SECONDS)" in told and store.root in told
    # It asked every fiftieth of a second, for thirty seconds and no longer: a writer
    # of another process for the lock file, a thread of this process for the lock of
    # the process, and not once for the file while another thread has it.
    assert sum(pauses) == pytest.approx(30.0) and max(pauses) <= 0.02 and len(pauses) >= 1500
    assert len(no_wait_without_end) == (len(pauses) + 1 if of_another_process else 0)
    assert (files_of(store), sorted(os.listdir(store.root)), meta_of(store)) == before
    assert held.go_on().version == version(content(2))
    assert (check_whole(store)["description"], values(other.rows("t"))) == ("one", ["2"])
    # Sent again, as it was told, the change is made.
    del pauses[:]
    CHANGES[change](other)
    assert pauses == []
    found = {"put": lambda: check_whole(store)["version"] == version(content(3)),
             "put of a new table": lambda: values(store.rows("new")) == ["3"],
             "update": lambda: check_whole(store)["description"] == "two",
             "delete": lambda: not store.exists("t")}
    assert found[change]()


def test_a_writer_refused_at_the_switch_takes_its_upload_away(
        store, other, monkeypatch, no_wait_without_end, in_the_middle):
    """The upload has been copied when another writer takes the lock and keeps it. The
    writer waits its time at the switch and gives up: its copy of the upload goes with
    it, and the table is the one the other writer leaves."""
    monkeypatch.setattr(tables, "LOCK_WAIT_SECONDS", 30.0, raising=False)
    store.put("t", content(1))
    pauses = a_clock_that_only_waiting_moves(monkeypatch)
    held = []

    def another_writer_takes_the_lock():
        held.append(in_the_middle(other, content(2)))
        assert len(uploads(store)) == 1     # this writer's copy, to be put in place

    with pytest.raises(LookupTableError) as refused:
        store.put("t", Upload(content(3), another_writer_takes_the_lock))
    assert type(refused.value).__name__ == "LookupTableBusy"
    assert sum(pauses) == pytest.approx(30.0)
    assert uploads(store) == [] and meta_of(store)["version"] == version(content(1))
    assert held[0].go_on().version == version(content(2))
    assert files_of(store) == sorted(["meta.json", "data-%s.csv" % version(content(1)),
                                      "data-%s.csv" % version(content(2))])
    assert check_whole(store)["version"] == version(content(2))


def test_a_writer_that_waits_gets_the_lock_once_it_is_free(
        store, other, monkeypatch, no_wait_without_end, in_the_middle):
    """The lock is taken when the writer comes to it and is given back while it waits:
    at its fourth try the writer has it, well inside its thirty seconds."""
    monkeypatch.setattr(tables, "LOCK_WAIT_SECONDS", 30.0, raising=False)
    store.put("t", content(1))
    held = in_the_middle(store, content(2))
    pauses = a_clock_that_only_waiting_moves(monkeypatch)
    count = tables._pause

    def pause(seconds):
        count(seconds)
        if len(pauses) == 3:
            assert held.go_on().version == version(content(2))

    monkeypatch.setattr(tables, "_pause", pause)
    assert other.put("t", content(3)).version == version(content(3))
    assert len(pauses) == 3 and sum(pauses) == pytest.approx(0.06)
    meta = check_whole(store)
    assert (meta["version"], meta["previous_version"]) == (version(content(3)),
                                                           version(content(2)))


@pytest.mark.parametrize("action", ["put", "delete"])
def test_a_process_told_not_to_wait_is_refused_at_the_lock_and_changes_nothing(
        store, in_the_middle, action):
    """Between two processes, with the setting at 0: the second process does not wait
    at all. Started again once the lock is free, it makes its change."""
    store.put("t", content(1))
    held = in_the_middle(store, content(2))
    before = (files_of(store), meta_of(store))
    refused = beside_in_a_process(store.root, action, 3, wait="0")
    assert refused.first.startswith("busy: "), \
        "the second process waits for the lock: %r" % (refused.first,)
    refused.finish("busy")
    assert "0 seconds (TRAILGREP_LOOKUP_LOCK_WAIT_SECONDS)" in refused.said[0]
    assert "nothing was changed, try again" in refused.said[0]
    assert (files_of(store), meta_of(store)) == before
    assert held.go_on().version == version(content(2))
    again = beside_in_a_process(store.root, action, 3)
    again.finish()
    assert again.said == ["done"]
    if action == "put":
        assert check_whole(store)["version"] == version(content(3))
    else:
        assert not store.exists("t") and not os.path.exists(folder_of(store))


def test_the_wait_for_the_lock_is_a_setting_with_a_range(monkeypatch):
    variable = "TRAILGREP_LOOKUP_LOCK_WAIT_SECONDS"
    assert tables.LOCK_WAIT_VARIABLE == variable

    def read(text):
        if text is None:
            monkeypatch.delenv(variable, raising=False)
        else:
            monkeypatch.setenv(variable, text)
        return tables._seconds(variable, tables.DEFAULT_LOCK_WAIT_SECONDS, 0.0,
                               tables.LOCK_WAIT_MOST)

    assert [read(text) for text in (None, "", " 12.5 ", "0", "-3", "7200", "soon", "nan")] \
        == [30.0, 30.0, 12.5, 0.0, 0.0, 3600.0, 30.0, 30.0]
    # The program reads it when it starts.
    child = subprocess.run(
        [sys.executable, "-B", "-c",
         "from trailgrep.enrich import tables; print(tables.LOCK_WAIT_SECONDS)"],
        env=dict(os.environ, PYTHONPATH=SRC, PYTHONDONTWRITEBYTECODE="1",
                 **{variable: "12.5"}),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
    assert child.stdout.strip() == "12.5", child.stderr
