"""Chunk engine: one odd answer about the settings of an index is not "there is no
such index".

A file system, most often a shared one, may answer "no such file" or an I/O error for
a file that is there, once, and be right a moment later. The settings file is what
makes a folder an index, so that one answer used to be taken for a fact: a search
answered "0, exactly" over stored events, `resolve` said of stored events that they
are not stored (and the caller stored them twice), a merge wrote a commit record for
no index and removed what it had merged, a deletion answered "done" and removed
nothing, a search over a pattern left indexes out, `create_index` made the index
again over itself and `delete_index` answered without deleting.

Every fault here is injected at one call, by its number: nothing waits or races.
"""

import builtins
import errno
import os
import sys

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import remote, store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.objstore import LocalStore
from trailgrep.query import QueryError, execute, parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_faults import Place, event, ids  # noqa: E402

#: The ids of twelve events, in the order `ids` gives them.
EVERY = sorted(str(number) for number in range(12))


@pytest.fixture(autouse=True)
def no_pause(monkeypatch):
    """A look that settled nothing is followed by the next one at once."""
    monkeypatch.setattr(store, "SETTINGS_PAUSE", 0.0, raising=False)


@pytest.fixture(params=["folder", "bucket"])
def place(request, tmp_path):
    return Place(tmp_path, request.param)


@pytest.fixture
def folder(tmp_path):
    return Place(tmp_path, "folder")


def filled(place, calls=4, per=3, index="t"):
    """An index with `calls` acknowledged batches of `per` events: `(engine, count)`."""
    writer = place.open()
    writer.create_index(index)
    number = 0
    for _ in range(calls):
        assert writer.ingest(index, [event(number + i) for i in range(per)]) == {
            "ingested": per, "rejected": 0}
        number += per
    return writer, number


def count(reader, query="_index=t | stats count() as n"):
    """`(count, says it is exact)` for a count over the index."""
    result = execute(parse(query), reader, None, None)
    return result.rows[0][0], bool(result.meta.get("exact")) and not result.meta.get("partial")


def found_in(place, index="t"):
    """What a new process finds in the index: its ids, or the words of its error."""
    try:
        return ids(place.open(), index)
    except EngineError as err:
        return "search fails: %s" % (str(err)[:90],)


def no_such_file(path):
    return FileNotFoundError(errno.ENOENT, "No such file or directory", str(path))


def io_error(path):
    return OSError(errno.EIO, "Input/output error", str(path))


class Odd(object):
    """From its `at`-th call on, `times` calls of `os.<what>` (or of `open` for
    reading) that `match(path)` picks raise `make(path)` and are not carried out.
    `calls` counts the calls that matched, `fired` those that failed."""

    def __init__(self, monkeypatch, what, match, make, at=1, times=1, modes=("r", "rb")):
        self.calls, self.fired = 0, 0
        owner = builtins if what == "open" else os
        real = getattr(owner, what)

        def wrapped(*args, **kwargs):
            path = args[0] if args else "."
            if what == "open":
                mode = args[1] if len(args) > 1 else kwargs.get("mode", "r")
                if mode not in modes:
                    return real(*args, **kwargs)
            if isinstance(path, (str, os.PathLike)) and match(os.fspath(path)):
                self.calls += 1
                if at <= self.calls < at + times:
                    self.fired += 1
                    raise make(os.fspath(path))
            return real(*args, **kwargs)

        monkeypatch.setattr(owner, what, wrapped)


def settings_of(place, index="t"):
    wanted = str(place.root / "chunks" / ("trailgrep-" + index) / store.META_FILE)
    return lambda path: path == wanted


def folder_of(place, index="t"):
    wanted = str(place.root / "chunks" / ("trailgrep-" + index))
    return lambda path: path == wanted


def steps(tmp_path, kind, monkeypatch, act, calls=4, what="open", make=no_such_file,
          pick=settings_of, times=1):
    """Run `act(engine)` on a new index of `calls` batches once for every call of
    `what` on the settings that it makes, with that call failing. Yields `(step, what
    the call said or raised, the place)`."""
    step = 1
    while True:
        spot = Place(tmp_path / ("%s-%d" % (what, step)), kind)
        writer, _ = filled(spot, calls=calls)
        with monkeypatch.context() as patch:
            fault = Odd(patch, what, pick(spot), make, at=step, times=times)
            try:
                said = act(writer)
            except EngineError as err:
                said = err
        if not fault.fired:
            return
        yield step, said, spot
        step += 1


# ------------------------------------------------------------------ reading


def test_a_search_of_stored_events_does_not_answer_zero_exactly(place, monkeypatch):
    writer, _ = filled(place)
    assert count(writer) == (12, True)
    with monkeypatch.context() as patch:
        fault = Odd(patch, "open", settings_of(place), no_such_file)
        answer = writer.search(["t"], {"size": 100, "track_total_hits": True,
                                       "query": {"match_all": {}}})
    assert fault.fired == 1
    assert answer["hits"]["total"] == {"value": 12, "relation": "eq"}, \
        "a search of 12 stored events answered %r" % (answer["hits"]["total"],)


@pytest.mark.parametrize("what", ["open", "stat", "listdir"])
def test_a_count_holds_whichever_look_at_the_index_is_answered_no_such_file(
        tmp_path, monkeypatch, what):
    pick = folder_of if what == "listdir" else settings_of
    wrong = [(step, said) for step, said, _ in steps(
        tmp_path, "folder", monkeypatch, count, what=what, pick=pick)
        if said != (12, True)]
    assert not wrong, "`stats count()` over 12 stored events, by the %s that was " \
        "answered 'no such file': %r" % (what, wrong)


@pytest.mark.parametrize("kind", ["receipt", "index"])
@pytest.mark.parametrize("what", ["open", "stat", "listdir"])
def test_resolve_does_not_say_of_stored_events_that_they_are_not_stored(
        place, monkeypatch, kind, what):
    writer = place.open()
    writer.create_index("t")
    batch = [event(number) for number in range(3)]
    saved = []
    # What an ingest node keeps of a publication, to ask what became of it when it
    # is stopped before the answer.
    with writer.checkpoint_publication(lambda pending, *_: saved.append(dict(pending))):
        writer.ingest("t", batch)
    pending = saved[0]
    if kind == "index":
        pending = {"kind": "index", "index": "t", "uid": pending["uid"],
                   "segments": [pending["segment"]]}
    worker = place.open()                      # the process that takes the work over
    assert worker.resolve("t", dict(pending)) is True
    pick = folder_of if what == "listdir" else settings_of
    step = 1
    while True:
        with monkeypatch.context() as patch:
            fault = Odd(patch, what, pick(place), no_such_file, at=step)
            verdict = worker.resolve("t", dict(pending))
        if not fault.fired:
            break
        # False is "they are not part of the index and will not be": on that verdict
        # every caller sends the events again.
        assert verdict is not False, "by the %s number %d that was answered 'no such " \
            "file', resolve said False of 3 events that are stored" % (what, step)
        step += 1
    assert step > 1 or what != "open"
    assert ids(place.open()) == ["0", "1", "2"]


def test_resolve_still_says_no_of_an_index_that_is_gone(place):
    writer = place.open()
    writer.create_index("t")
    saved = []
    with writer.checkpoint_publication(lambda pending, *_: saved.append(dict(pending))):
        writer.ingest("t", [event(1)])
    worker = place.open()
    place.open().delete_index("t")
    assert worker.resolve("t", dict(saved[0])) is False
    place.open().create_index("t")             # another index of the name
    assert worker.resolve("t", dict(saved[0])) is False
    assert ids(place.open()) == []


# ------------------------------------------------------------------ rewriting


def test_a_merge_keeps_the_index_whichever_read_of_the_settings_fails(
        tmp_path, monkeypatch):
    broken, seen = [], 0
    for step, said, spot in steps(tmp_path, "folder", monkeypatch,
                                  lambda writer: writer.compact("t")):
        seen += 1
        if found_in(spot) != EVERY:
            broken.append((step, found_in(spot)))
    assert seen >= 3
    assert not broken, "12 events were stored before the merge; after it, by the read " \
        "of the settings that was answered 'no such file': %r" % (broken,)


def test_an_ingest_that_sets_off_a_merge_and_answers_ok_leaves_the_index_whole(
        tmp_path, monkeypatch):
    more = [event(21 + number) for number in range(3)]
    broken, seen = [], 0
    for step, said, spot in steps(tmp_path, "folder", monkeypatch,
                                  lambda writer: writer.ingest("t", more), calls=7):
        seen += 1                              # the eighth batch sets off a merge
        found = found_in(spot)
        if said == {"ingested": 3, "rejected": 0} and found != sorted(
                str(number) for number in range(24)):
            broken.append((step, found))
    assert seen >= 5
    assert not broken, "ingest answered ok for the 24th event; afterwards, by the read " \
        "of the settings that was answered 'no such file': %r" % (broken,)


def test_a_deletion_that_answers_done_has_removed_the_event(tmp_path, monkeypatch):
    kept, broken, seen = [], [], 0
    without = [name for name in EVERY if name != "1"]
    for step, said, spot in steps(
            tmp_path, "folder", monkeypatch,
            lambda writer: writer.delete_matching("t", '_id:"1"')):
        seen += 1
        found = found_in(spot)
        if isinstance(said, dict) and found != without:
            kept.append((step, found))         # "done", and the event is still there
        elif found not in (EVERY, without):
            broken.append((step, found))
    assert seen >= 5
    assert not kept and not broken, \
        "delete_matching('_id:\"1\"') answered done with the event still stored at " \
        "%r; the index was wrong afterwards at %r" % (kept, broken)


def test_a_look_at_an_index_without_settings_is_no_empty_look(folder):
    """The empty look was what a commit, a deletion and a search took for an index
    that holds nothing."""
    writer, _ = filled(folder)
    held = writer._folder("t")
    path = str(folder.root / "chunks" / "trailgrep-t" / store.META_FILE)
    kept = open(path, "rb").read()
    os.unlink(path)
    records = sorted(name for name in os.listdir(os.path.dirname(path))
                     if name.startswith("commit."))
    for look in (held.survey, held.live, held.segments, held.read_view, held.commit,
                 held.seal, held.sweep):
        with pytest.raises(EngineError) as missing:
            look()
        assert missing.value.status == 404
    assert sorted(name for name in os.listdir(os.path.dirname(path))
                  if name.startswith("commit.")) == records, "no record for no index"
    with open(path, "wb") as out:
        out.write(kept)
    assert ids(folder.open()) == EVERY


# ------------------------------------------------------------------ which indexes there are


QUERY = "_index=a* | stats count() as n"


def two_indexes(place):
    writer = place.open()
    for name in ("a1", "a2"):
        writer.create_index(name)
        writer.ingest(name, [event(number) for number in range(3)])
    assert count(writer, QUERY) == (6, True)
    return writer


@pytest.mark.parametrize("make", [io_error, no_such_file])
def test_a_search_over_a_pattern_leaves_no_index_out_after_one_odd_answer(
        folder, monkeypatch, make):
    writer = two_indexes(folder)
    with monkeypatch.context() as patch:
        fault = Odd(patch, "stat", settings_of(folder, "a2"), make)
        assert count(writer, QUERY) == (6, True)
        assert writer.list_indexes() == ["a1", "a2"]
    assert fault.fired == 1


def test_a_search_over_a_pattern_fails_when_an_index_cannot_be_looked_at(
        folder, monkeypatch):
    writer = two_indexes(folder)
    with monkeypatch.context() as patch:
        fault = Odd(patch, "stat", settings_of(folder, "a2"), io_error, times=99)
        with pytest.raises(EngineError) as failed:
            count(writer, QUERY)               # not "3, exactly"
        with pytest.raises(EngineError):
            writer.list_indexes()
    assert fault.fired == 2 * store.SETTINGS_LOOKS, "asked a bounded number of times"
    assert failed.value.status != 404 and "a2" in str(failed.value)
    assert count(writer, QUERY) == (6, True)


def test_a_search_over_a_pattern_finds_the_indexes_when_the_root_is_not_found_once(
        folder, monkeypatch):
    writer = two_indexes(folder)
    root = str(folder.root / "chunks")
    with monkeypatch.context() as patch:
        fault = Odd(patch, "listdir", lambda path: path == root, no_such_file)
        assert count(writer, QUERY) == (6, True)
    assert fault.fired == 1
    with monkeypatch.context() as patch:
        Odd(patch, "listdir", lambda path: path == root, no_such_file, times=99)
        with pytest.raises(EngineError) as failed:
            writer.list_indexes()              # its folder lists it: not "no index"
    assert failed.value.status != 404


def test_an_engine_whose_folder_was_never_made_has_no_index_and_does_not_wait(
        tmp_path, monkeypatch):
    slept = []
    monkeypatch.setattr(store, "SETTINGS_PAUSE", 5.0)
    monkeypatch.setattr(store.time, "sleep", slept.append)
    engine = ChunkEngine(str(tmp_path / "none" / "chunks"), scan_workers=0)
    assert engine.list_indexes() == []
    assert engine.index_exists("t") is False
    with pytest.raises(EngineError) as missing:
        engine.search(["t"], {"query": {"match_all": {}}})
    assert missing.value.status == 404
    assert slept == [], "looks that agree follow each other at once"


# ------------------------------------------------------------------ creating and deleting


def test_create_index_leaves_an_index_alone_whose_settings_cannot_be_looked_at(
        folder, monkeypatch):
    writer, _ = filled(folder)
    uid = writer.index_uid("t")
    # The two looks `create_index` takes at the settings, one before it has the lock
    # and one with it, both failing.
    for make, times in ((io_error, 2), (no_such_file, 2), (io_error, 99), (no_such_file, 99)):
        with monkeypatch.context() as patch:
            fault = Odd(patch, "stat", settings_of(folder), make, times=times)
            try:
                writer.create_index("t")       # "make sure it is there", as at every start
            except EngineError as err:
                assert times == 99 and err.status != 404
            else:
                assert times == 2
        # "No such file" for a file that the last look lists is asked once more
        # (`store.asked`): the file may have been made during that look.
        most = store.SETTINGS_LOOKS + (1 if make is no_such_file else 0)
        assert fault.fired == min(times, most)
        reader = folder.open()
        assert (reader.index_uid("t"), ids(reader)) == (uid, EVERY), \
            "create_index of an index that holds 12 events left another one"


def test_delete_index_deletes_or_fails_and_never_answers_ok_with_the_index_there(
        place, monkeypatch):
    for what, make, times, modes in (
            ("stat", io_error, 1, None), ("stat", no_such_file, 1, None),
            ("open", no_such_file, 1, ("r", "rb")), ("stat", io_error, 99, None),
            ("open", no_such_file, 99, ("r", "rb")), ("open", no_such_file, 99, ("a+",))):
        name = "d%d%s" % (times, what[0]) + make.__name__[0] + (modes or ("",))[0][:1]
        writer = place.open()
        writer.create_index(name)
        writer.ingest(name, [event(1)])
        target = os.path.join(str(place.root / "chunks" / ("trailgrep-" + name)),
                              "lock" if modes == ("a+",) else store.META_FILE)
        with monkeypatch.context() as patch:
            Odd(patch, what, lambda path: path == target, make, times=times,
                modes=modes or ("r", "rb"))
            try:
                writer.delete_index(name)
                said = "ok"
            except EngineError as err:
                said = err
        there = place.open().index_exists(name)
        if said == "ok":
            assert not there, "delete_index answered ok and the index %s is there" % (name,)
        else:
            assert said.status != 404 and there and ids(place.open(), name) == ["1"]


def test_an_index_that_another_process_deleted_is_gone_and_not_empty(place):
    writer, _ = filled(place)
    reader = place.open()
    assert ids(reader) == EVERY
    place.open().delete_index("t")
    for call in (lambda: reader.search(["t"], {"query": {"match_all": {}}}),
                 lambda: reader.compact("t"),
                 lambda: reader.delete_matching("t", '_id:"1"'),
                 lambda: reader.ingest("t", [event(99)])):
        with pytest.raises(EngineError) as missing:
            call()
        assert missing.value.status == 404
    with pytest.raises(QueryError, match="unknown index"):
        count(reader)                          # and not "0, exactly"
    assert reader.index_exists("t") is False and reader.list_indexes() == []
    reader.delete_index("t")                   # gone is what was asked


def test_an_index_that_is_made_while_it_is_asked_for_is_found(folder, monkeypatch):
    """The first look finds no settings, and they are written before the second."""
    asking = folder.open()
    path = str(folder.root / "chunks" / "trailgrep-t" / store.META_FILE)
    real = os.stat
    made = []

    def stat(target, *args, **kwargs):
        if os.fspath(target) == path and not made:
            made.append(target)
            other = folder.open()
            other.create_index("t")
            other.ingest("t", [event(1)])
            raise no_such_file(path)
        return real(target, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    assert asking.index_exists("t") is True and ids(asking) == ["1"]


# ------------------------------------------------------------------ an answer that stays


def test_settings_the_folder_lists_and_that_cannot_be_opened_are_an_error(
        place, monkeypatch):
    writer, _ = filled(place)
    saved = []
    with writer.checkpoint_publication(lambda pending, *_: saved.append(dict(pending))):
        writer.ingest("t", [event(12)])
    every = sorted(EVERY + ["12"])
    calls = [lambda: writer.search(["t"], {"query": {"match_all": {}}}),
             lambda: count(writer), lambda: writer.compact("t"),
             lambda: writer.delete_matching("t", '_id:"1"'),
             lambda: writer.apply_retention("t"), lambda: writer.set_retention("t", 30),
             lambda: writer.ingest("t", [event(99)]), lambda: writer.index_uid("t"),
             lambda: writer.repair("t"), lambda: writer.delete_index("t")]
    with monkeypatch.context() as patch:
        fault = Odd(patch, "open", settings_of(place), no_such_file, times=10 ** 6)
        for number, call in enumerate(calls):
            before = fault.fired
            with pytest.raises(EngineError) as failed:
                call()
            assert failed.value.status != 404, "call %d said that there is no index" % number
            assert fault.fired > before
        assert writer.resolve("t", dict(saved[0])) is None, "it cannot be told: ask again"
    assert ids(place.open()) == every, "and nothing was changed"


def test_the_looks_are_as_many_as_the_setting_says_and_wait_only_in_doubt(
        folder, monkeypatch):
    writer, _ = filled(folder)
    held = writer._folder("t")
    slept = []
    monkeypatch.setattr(store.time, "sleep", slept.append)
    for looks in (2, 3, 7):
        monkeypatch.setattr(store, "SETTINGS_LOOKS", looks)
        monkeypatch.setattr(store, "SETTINGS_PAUSE", 0.25)
        del slept[:]
        with monkeypatch.context() as patch:
            fault = Odd(patch, "open", settings_of(folder), no_such_file, times=looks - 1)
            assert held.uid() == writer.index_uid("t")      # the last look settles it
        assert fault.fired == looks - 1 and slept == [0.25] * (looks - 1)
        del slept[:]
        # The file is listed at the last look and was not there: one look more, which
        # settles it here and does not in the block after this one.
        with monkeypatch.context() as patch:
            fault = Odd(patch, "open", settings_of(folder), no_such_file, times=looks)
            assert held.uid() == writer.index_uid("t")
        assert fault.fired == looks and slept == [0.25] * looks
        del slept[:]
        with monkeypatch.context() as patch:
            fault = Odd(patch, "open", settings_of(folder), no_such_file, times=looks + 1)
            with pytest.raises(EngineError) as failed:
                held.meta()
        assert fault.fired == looks + 1 and slept == [0.25] * looks, \
            "no pause after the last look"
        assert failed.value.status is None
        assert "asked %d times" % (looks + 1) in str(failed.value)


@pytest.mark.parametrize("variable, reader, default, low, high", [
    ("TRAILGREP_CHUNK_SETTINGS_LOOKS", "_settings_looks", 3, 2, 20),
    ("TRAILGREP_CHUNK_SETTINGS_PAUSE", "_settings_pause", 0.05, 0.0, 5.0)])
def test_the_two_settings_have_a_default_and_a_range(monkeypatch, variable, reader, default,
                                                     low, high):
    read = getattr(store, reader)
    assert variable in (store.SETTINGS_LOOKS_VARIABLE, store.SETTINGS_PAUSE_VARIABLE)
    monkeypatch.delenv(variable, raising=False)
    assert read() == default
    for text, wanted in (("", default), ("many", default), ("nan", default), ("4", 4),
                         ("-3", low), ("0", low), ("1000", high), (" 2 ", 2)):
        monkeypatch.setenv(variable, text)
        assert read() == wanted, text
    assert low <= store.SETTINGS_LOOKS <= 20 and 0.0 <= store.SETTINGS_PAUSE <= 5.0


# ------------------------------------------------------------------ a bucket


class Refused(object):
    """From its `at`-th call on, `times` calls of `Bucket.<name>` for the settings of
    an index are answered "not there"."""

    def __init__(self, monkeypatch, name, at=1, times=1):
        self.calls, self.fired = 0, 0
        real = getattr(remote.Bucket, name)

        def wrapped(bucket, key, *args, **kwargs):
            if key.endswith("/" + store.META_FILE):
                self.calls += 1
                if at <= self.calls < at + times:
                    self.fired += 1
                    raise no_such_file(key)
            return real(bucket, key, *args, **kwargs)

        monkeypatch.setattr(remote.Bucket, name, wrapped)


class Lake(object):
    """A bucket through a store object, as one of a provider is."""

    def __init__(self, tmp_path):
        self.root, self.count = tmp_path, 0

    def open(self):
        self.count += 1
        return ChunkEngine("store://lake", store=LocalStore(str(self.root / "data")),
                           cache_dir=str(self.root / ("cache-%d" % self.count)),
                           lease_settle=0, list_seconds=0, scan_workers=0)


@pytest.mark.parametrize("times", [1, 2, 10 ** 6])
def test_in_a_bucket_resolve_does_not_take_one_not_there_for_no_index(
        tmp_path, monkeypatch, times):
    lake = Lake(tmp_path)
    writer = lake.open()
    writer.create_index("t")
    batch = [event(number) for number in range(3)]
    saved = []
    with writer.checkpoint_publication(lambda pending, *_: saved.append(dict(pending))):
        writer.ingest("t", batch)
    for pending in (saved[0], {"kind": "index", "index": "t", "uid": saved[0]["uid"],
                               "segments": [saved[0]["segment"]]}):
        step = 1
        while True:
            worker = lake.open()
            with monkeypatch.context() as patch:
                fault = Refused(patch, "get", at=step, times=times)
                verdict = worker.resolve("t", dict(pending))
            if not fault.fired:
                break
            assert verdict is not False, "resolve said False of stored events (%s, read " \
                "%d of the settings answered 'not there')" % (pending["kind"], step)
            assert verdict is True or times > 2
            step += 1
        assert step > 1
    assert ids(lake.open()) == ["0", "1", "2"]


@pytest.mark.parametrize("name", ["get", "get_tagged"])
@pytest.mark.parametrize("times", [1, 10 ** 6])
def test_in_a_bucket_delete_index_does_not_answer_ok_with_the_index_there(
        tmp_path, monkeypatch, name, times):
    lake = Lake(tmp_path)
    writer = lake.open()
    writer.create_index("t")
    writer.ingest("t", [event(1)])
    with monkeypatch.context() as patch:
        fault = Refused(patch, name, times=times)
        try:
            writer.delete_index("t")
            said = "ok"
        except EngineError as err:
            said = err
    assert fault.fired
    there = lake.open().index_exists("t")
    if said == "ok":
        assert not there and times == 1
    else:
        assert said.status != 404 and there and ids(lake.open()) == ["1"]


# ------------------------------------------------------------------ the lock


@pytest.mark.parametrize("act", [
    lambda engine: engine.compact("t"),
    lambda engine: engine.repair("t"),
    lambda engine: engine.set_retention("t", 30),
    lambda engine: engine.apply_retention("t"),
    lambda engine: engine.delete_matching("t", '_id:"1"'),
], ids=["compact", "repair", "set_retention", "apply_retention", "delete_matching"])
def test_a_lock_that_is_answered_not_there_is_no_missing_index(folder, monkeypatch, act):
    """The lock of a folder is a file in it. "No such file" for it means that the
    folder is gone, which was told as "no such index" by every operation but
    `delete_index`: a caller that takes a 404 for a refusal gave the request up."""
    writer, _ = filled(folder)
    assert writer.set_retention("t", 3650) == 3650
    lock = str(folder.root / "chunks" / "trailgrep-t" / "lock")
    with monkeypatch.context() as patch:
        fault = Odd(patch, "open", lambda path: path == lock, no_such_file, times=99,
                    modes=("a+",))
        with pytest.raises(EngineError) as caught:
            act(writer)
    assert fault.fired and caught.value.status != 404, \
        "an index that is there was called missing: %s" % (caught.value,)
    reader = folder.open()
    assert ids(reader) == EVERY and reader.retention("t") == 3650


def test_a_lock_that_is_not_there_because_the_index_is_gone_is_still_a_404(folder):
    writer, _ = filled(folder)
    held = writer._folder("t")
    folder.open().delete_index("t")
    with pytest.raises(EngineError) as caught:
        with held.locked():
            pass
    assert caught.value.status == 404


#: Operations that take the lock of the index `t`: what each does, what it leaves of
#: the twelve events, and the retention the index has afterwards.
LOCKING = {
    "compact": (lambda engine: engine.compact("t"), EVERY, 3650),
    "repair": (lambda engine: engine.repair("t"), EVERY, 3650),
    "set_retention": (lambda engine: engine.set_retention("t", 30), EVERY, 30),
    "apply_retention": (lambda engine: engine.apply_retention("t"), EVERY, 3650),
    "delete_matching": (lambda engine: engine.delete_matching("t", '_id:"1"'),
                        [key for key in EVERY if key != "1"], 3650),
}


@pytest.mark.parametrize("make", [no_such_file, io_error], ids=["no-such-file", "error"])
@pytest.mark.parametrize("times", [1, 2])
@pytest.mark.parametrize("name", sorted(LOCKING))
def test_a_lock_that_is_answered_wrongly_is_asked_again(folder, monkeypatch, name, times,
                                                        make):
    """One "no such file" for the lock, or one error, is the answer of a moment, as it
    is for the settings. It failed the operation, with a 503 where the settings were
    there. The lock is asked for as many times as the settings are, and the operation
    is carried out when it answers."""
    act, left, retention = LOCKING[name]
    writer, _ = filled(folder)
    assert writer.set_retention("t", 3650) == 3650
    lock = str(folder.root / "chunks" / "trailgrep-t" / "lock")
    with monkeypatch.context() as patch:
        fault = Odd(patch, "open", lambda path: path == lock, make, times=times,
                    modes=("a+",))
        act(writer)
    assert fault.fired == times
    reader = folder.open()
    assert ids(reader) == left and reader.retention("t") == retention


@pytest.mark.parametrize("times", [1, 2])
def test_a_deletion_asks_again_for_a_lock_that_is_answered_not_there(folder, monkeypatch,
                                                                     times):
    writer, _ = filled(folder)
    lock = str(folder.root / "chunks" / "trailgrep-t" / "lock")
    with monkeypatch.context() as patch:
        fault = Odd(patch, "open", lambda path: path == lock, no_such_file, times=times,
                    modes=("a+",))
        writer.delete_index("t")
    assert fault.fired == times and not folder.open().index_exists("t")


def test_a_lock_that_is_never_there_is_asked_for_a_set_number_of_times(folder, monkeypatch):
    """Not for ever: as many times as the settings are asked for. Here the folder of
    the engine does not list the folder of the index either, and the settings are
    there: the call fails, with an error that is no 404, and changes nothing."""
    writer, _ = filled(folder)
    root = str(folder.root / "chunks")
    lock = os.path.join(root, "trailgrep-t", "lock")
    listdir = os.listdir

    def without_the_folder(path="."):
        return [name for name in listdir(path)
                if not (os.fspath(path) == root and name == "trailgrep-t")]

    with monkeypatch.context() as patch:
        fault = Odd(patch, "open", lambda path: path == lock, no_such_file, times=99,
                    modes=("a+",))
        patch.setattr(os, "listdir", without_the_folder)
        with pytest.raises(EngineError) as caught:
            writer.compact("t")
    assert fault.fired == store.SETTINGS_LOOKS and caught.value.status == 503
    assert ids(folder.open()) == EVERY
