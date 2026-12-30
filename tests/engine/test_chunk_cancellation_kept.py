"""The proof that a publication was cancelled is kept for as long as the index is.

A writer that dies between the reservation of a receipt and the receipt leaves a
publication nobody finishes. Whoever takes its work asks what became of it, and a
publication that is not finished is settled by cancelling it: the reservation becomes
a void receipt. That receipt is the proof. It was removed seven days after it was
written, and nothing was kept in its place. A job that was started again later than
that asked, and was told "it cannot be told", for ever: nothing that was stored told
its cancelled publication from one that was published, merged twice and emptied. The
job stopped with "still unresolved: no events replayed" every time it was started.

Now an old void receipt is put away instead: its name is added to one record of the
index, a file of names that is only ever added to, and only then is the receipt
removed. Whoever asks is told "cancelled" from the receipt or from the record,
however long ago that was. There is no age at which the answer changes.

Each state a publication can be in is made here, in a folder and in a bucket, and
asked through everyone who asks: the engine, an ingest node, the meter of a
connection, and the writer of the publication itself.
"""

import builtins
import errno
import io
import os
import time

import pytest

from trailgrep.cluster import ingestnode
from trailgrep.connections import metering
from trailgrep.engine import EngineError
from trailgrep.engine.chunk import receipt, remote, store
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.receipt import VOID
from trailgrep.query import execute, parse


#: Whether the index is in a bucket: both places are held to the same answers.
PLACES = [False, True]
#: What the name of the record of the cancelled publications of an index begins with.
RECORD = "voided"
#: Longer than anything of an index is kept as a file of its own.
TEN_YEARS = 3650 * 86400.0
#: How many names a record holds that is called long here.
MANY = 20000
#: A block that a long record is read in, small enough that names lie across its ends.
SMALL_BLOCK = 4096


class Killed(BaseException):
    """The process is gone: nothing after this line of the writer runs."""


def open_engine(root, bucket, cache):
    return ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=bucket,
                       cache_dir=str(root / cache), lease_settle=0, grace_seconds=0)


def start(root, bucket):
    """An empty index, and the engine of whoever looks after it."""
    other = open_engine(root, bucket, "recovery")
    other.create_index("t")
    return other


def event(number):
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json",
            "_id": str(number), "n": number}


def ids(reader):
    found = reader.search(["t"], {"size": 100, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def count(reader):
    return execute(parse("_index=t | stats count() as n"), reader, None, None)


def interrupt(root, bucket, number):
    """A publication whose writer died after its checkpoint was saved and before its
    receipt was written: what the checkpoint holds."""
    writer = open_engine(root, bucket, "writer-%d" % number)
    saved = []

    def die(token, before, rejected):
        saved.append(token)
        raise Killed()

    with writer.checkpoint_publication(die), pytest.raises(Killed):
        writer.ingest("t", [event(number)])
    token, = saved
    return token


def publish(engine, number):
    """A publication that was made: what its checkpoint holds."""
    saved = []
    with engine.checkpoint_publication(lambda token, *_: saved.append(token)):
        engine.ingest("t", [event(number)])
    token, = saved
    return token


def age(root, seconds):
    """Make everything stored look `seconds` old."""
    then = time.time() - seconds
    for path in (root / "data").rglob("*"):
        if path.is_file():
            os.utime(str(path), (then, then))


def maintain(engine):
    """One maintenance pass as an ingest node's tidy or an operator's compaction
    makes it: a sweep of the index with its lock held."""
    folder = engine._folder("t")
    folder.refresh()
    with folder.locked():
        folder.sweep()
    folder.refresh()


def passes(root, engine, seconds, times=2):
    """Maintenance passes, each after nobody touched the index for `seconds`."""
    for _ in range(times):
        age(root, seconds)
        maintain(engine)


def receipts(root):
    """The receipts that are stored, by name: what each holds."""
    return dict((path.name, path.read_bytes()) for path in (root / "data").rglob("added.*")
                if not path.name.endswith(".tmp"))


def records(root):
    """The records of cancelled publications that are stored, by name: what each holds."""
    return dict((path.name, path.read_bytes()) for path in (root / "data").rglob(RECORD + "*"))


def names_in(data):
    """The names a record holds, in its order."""
    assert data[:1] == b"\n" and data[-1:] == b"\n", "the record is whole lines after an empty one"
    return data.decode("ascii").split("\n")[1:-1]


def segments(root):
    return sorted(path.name for path in (root / "data").rglob("*.tgs"))


def name_of(token):
    return receipt.name_of(token["segment"], token["size"], token["uid"])


def put_away(root, bucket, engine, token):
    """Nobody asks about a publication that was left, for longer than a void receipt
    stays a file: one pass cancels the reservation, one removes the segment, and one
    puts the receipt away."""
    passes(root, engine, 2 * store.STALE_SECONDS)
    passes(root, engine, store.VOID_SECONDS + store.STALE_SECONDS)


# -- who asks ------------------------------------------------------------------------


def the_engine(engine, token):
    return engine.resolve("t", token)


def an_ingest_node(engine, token):
    return ingestnode._Guarded(engine, lambda: True).resolve("t", token)


def the_meter_of_a_connection(engine, token):
    return metering.MeteredEngine(engine, lambda batch: None).resolve("t", token)


def the_writer_itself(engine, token):
    """The writer of the publication, when it finds that its reservation is not what
    it left: it goes on (its segment is part of the index), it refuses the request
    with 409 (the publication was cancelled), or it says 503 (it cannot be told)."""
    folder = engine._folder("t")
    try:
        folder._check_prior_receipt(token["segment"], token["size"], token["uid"])
    except EngineError as err:
        assert err.status in (409, 503), err
        assert (err.status == 409) == ("cancelled during recovery" in str(err))
        return False if err.status == 409 else None
    return True


READERS = [the_engine, an_ingest_node, the_meter_of_a_connection, the_writer_itself]


# -- the states a publication can be in ----------------------------------------------


def left_by_its_writer(root, bucket):
    """Reserved and never finished: whoever asks first cancels it."""
    other = start(root, bucket)
    return other, interrupt(root, bucket, 1)


def cancelled_by_who_asked(root, bucket):
    other, token = left_by_its_writer(root, bucket)
    assert other.resolve("t", token) is False
    return other, token


def cancelled_by_a_sweep(root, bucket):
    """Nobody asked: one pass cancelled the reservation, the next removed the segment."""
    other, token = left_by_its_writer(root, bucket)
    passes(root, other, 2 * store.STALE_SECONDS)
    return other, token


def put_away_after_a_sweep(root, bucket):
    other, token = left_by_its_writer(root, bucket)
    put_away(root, bucket, other, token)
    return other, token


def put_away_after_who_asked(root, bucket):
    other, token = cancelled_by_who_asked(root, bucket)
    put_away(root, bucket, other, token)
    return other, token


def put_away_ten_years_ago(root, bucket):
    """And the index was written to, compacted and swept many times since."""
    other, token = put_away_after_a_sweep(root, bucket)
    for number in (7, 8, 9):
        other.ingest("t", [event(number)])
        other.compact("t")
        passes(root, other, TEN_YEARS)
    return other, token


def put_away_and_sent_again(root, bucket):
    other, token = put_away_after_a_sweep(root, bucket)
    other.ingest("t", [event(1)])
    passes(root, other, store.VOID_SECONDS + store.STALE_SECONDS)
    return other, token


def published(root, bucket):
    other = start(root, bucket)
    return other, publish(other, 1)


def published_and_merged_twice(root, bucket):
    other, token = published(root, bucket)
    for number in (2, 3):
        other.ingest("t", [event(number)])
        other.compact("t")
        passes(root, other, store.VOID_SECONDS + store.STALE_SECONDS)
    assert ids(other) == ["1", "2", "3"]
    return other, token


def published_and_emptied(root, bucket):
    """Published, merged twice, and every event of it deleted since: nothing that is
    stored says what became of it. Another publication of the index was cancelled
    and put away meanwhile."""
    other, token = published_and_merged_twice(root, bucket)
    put_away(root, bucket, other, interrupt(root, bucket, 4))
    other.delete_matching("t", "*")
    other.compact("t")
    passes(root, other, TEN_YEARS)
    assert ids(other) == [] and segments(root) == []
    return other, token


def never_made(root, bucket):
    """A publication nobody made, in an index that has a cancelled one put away."""
    other, token = put_away_after_a_sweep(root, bucket)
    return other, dict(token, segment="0000000000000-000000000000")


def of_an_index_that_was_made_again(root, bucket):
    other, token = put_away_after_a_sweep(root, bucket)
    other.delete_index("t")
    other.create_index("t")
    return other, token


#: Each state, and what whoever asks about a publication in it is told: that it is
#: part of the index, that it was cancelled, or that it cannot be told.
STATES = [
    (left_by_its_writer, False),
    (cancelled_by_who_asked, False),
    (cancelled_by_a_sweep, False),
    (put_away_after_a_sweep, False),
    (put_away_after_who_asked, False),
    (put_away_ten_years_ago, False),
    (put_away_and_sent_again, False),
    (published, True),
    (published_and_merged_twice, True),
    (published_and_emptied, None),
    (never_made, None),
    (of_an_index_that_was_made_again, False),
]


@pytest.mark.parametrize("bucket", PLACES)
@pytest.mark.parametrize("ask", READERS, ids=lambda ask: ask.__name__)
@pytest.mark.parametrize("state, verdict", STATES,
                         ids=lambda item: getattr(item, "__name__", None))
def test_whoever_asks_is_told_what_became_of_the_publication(tmp_path, bucket, ask, state,
                                                             verdict):
    other, token = state(tmp_path, bucket)
    before = ids(other)
    assert ask(other, token) is verdict
    # Asking changes nothing that is stored for a search, and the answer stands.
    assert ask(other, token) is verdict
    assert ids(other) == before and count(other).meta["exact"]
    # It stands for a machine that was started since, too.
    assert ask(open_engine(tmp_path, bucket, "later"), token) is verdict


@pytest.mark.parametrize("bucket", PLACES)
@pytest.mark.parametrize("ask", READERS, ids=lambda ask: ask.__name__)
def test_a_cancelled_publication_and_an_emptied_one_are_told_apart_after_ten_years(
        tmp_path, bucket, ask):
    other = start(tmp_path, bucket)
    made = publish(other, 1)
    for number in (2, 3):
        other.ingest("t", [event(number)])
        other.compact("t")
    cancelled = interrupt(tmp_path, bucket, 4)
    put_away(tmp_path, bucket, other, cancelled)
    other.delete_matching("t", "*")
    other.compact("t")
    passes(tmp_path, other, TEN_YEARS, times=3)
    # Nothing of either is stored as a file of its own.
    assert segments(tmp_path) == [] and receipts(tmp_path) == {}
    assert ask(other, cancelled) is False
    assert ask(other, made) is None


@pytest.mark.parametrize("bucket", PLACES)
@pytest.mark.parametrize("seconds", [store.STALE_SECONDS, store.DEFAULT_UNACKED_SECONDS + 1,
                                     30 * 86400.0, 400 * 86400.0, TEN_YEARS + 86400.0])
def test_the_answer_does_not_depend_on_how_long_ago_the_publication_was_cancelled(
        tmp_path, bucket, seconds):
    other = start(tmp_path, bucket)
    token = interrupt(tmp_path, bucket, 1)
    passes(tmp_path, other, 2 * store.STALE_SECONDS)
    passes(tmp_path, other, seconds, times=3)
    assert other.resolve("t", token) is False
    assert ids(other) == [] and count(other).meta["exact"]
    # The events are sent again, and are stored once.
    other.ingest("t", [event(1)])
    passes(tmp_path, other, seconds)
    assert ids(other) == ["1"] and other.resolve("t", token) is False


# -- where the proof is --------------------------------------------------------------


@pytest.mark.parametrize("bucket", PLACES)
def test_an_old_void_receipt_becomes_one_line_of_one_record(tmp_path, bucket):
    other = start(tmp_path, bucket)
    first = interrupt(tmp_path, bucket, 1)
    passes(tmp_path, other, 2 * store.STALE_SECONDS)
    # Younger than a segment without a receipt is kept, it stays the file it is.
    assert receipts(tmp_path) == {name_of(first): VOID} and records(tmp_path) == {}
    passes(tmp_path, other, store.VOID_SECONDS + store.STALE_SECONDS)
    assert receipts(tmp_path) == {}
    (name, data), = records(tmp_path).items()
    assert name == receipt.voided_name(first["uid"]) == RECORD + "." + name.split(".")[1]
    assert names_in(data) == [name_of(first)]
    # The next one is added to the same record, after the first.
    second = interrupt(tmp_path, bucket, 2)
    put_away(tmp_path, bucket, other, second)
    assert receipts(tmp_path) == {}
    (again, data), = records(tmp_path).items()
    assert again == name and names_in(data) == [name_of(first), name_of(second)]
    assert other.resolve("t", first) is False and other.resolve("t", second) is False


@pytest.mark.parametrize("bucket", PLACES)
def test_the_receipt_is_removed_only_when_the_record_holds_its_name(tmp_path, monkeypatch,
                                                                    bucket):
    other = start(tmp_path, bucket)
    token = interrupt(tmp_path, bucket, 1)
    passes(tmp_path, other, 2 * store.STALE_SECONDS)
    name = name_of(token)
    seen = []
    unlink = os.unlink

    def watched(path, *args, **kwargs):
        if os.path.basename(str(path)) == name:
            # What a reader finds that looks at this very moment.
            seen.append([names_in(data) for data in records(tmp_path).values()])
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", watched)
    monkeypatch.setattr(os, "remove", watched)
    passes(tmp_path, other, store.VOID_SECONDS + store.STALE_SECONDS)
    assert seen == [[[name]]], "the name was in the record before the receipt was removed"
    assert receipts(tmp_path) == {}


@pytest.mark.parametrize("bucket", PLACES)
def test_a_sweep_that_cannot_write_the_record_leaves_the_receipt(tmp_path, monkeypatch, bucket):
    other = start(tmp_path, bucket)
    token = interrupt(tmp_path, bucket, 1)
    passes(tmp_path, other, 2 * store.STALE_SECONDS)
    real = builtins.open

    def full(file, mode="r", *args, **kwargs):
        if os.path.basename(str(file)).startswith(RECORD) and mode != "rb":
            raise OSError(errno.ENOSPC, "no space left on device")
        return real(file, mode, *args, **kwargs)

    taken = {}
    with monkeypatch.context() as broken:
        broken.setattr(builtins, "open", full)
        for method in ("put", "put_if_absent", "put_if_match"):
            taken[method] = getattr(remote.Bucket, method)

            def refuse(self, key, *args, _method=method):
                if RECORD in key:
                    raise EngineError("the bucket did not take the object")
                return taken[_method](self, key, *args)

            broken.setattr(remote.Bucket, method, refuse)
        passes(tmp_path, other, store.VOID_SECONDS + store.STALE_SECONDS, times=3)
        # Nothing was dropped: the proof is where it was, and is the answer.
        assert receipts(tmp_path) == {name_of(token): VOID}
        assert not any(names_in(data) for data in records(tmp_path).values() if data)
        assert other.resolve("t", token) is False
    # The next sweep that can write it puts the receipt away.
    passes(tmp_path, other, store.VOID_SECONDS + store.STALE_SECONDS)
    assert receipts(tmp_path) == {}
    assert [names_in(data) for data in records(tmp_path).values()] == [[name_of(token)]]
    assert other.resolve("t", token) is False


@pytest.mark.parametrize("bucket", PLACES)
def test_a_receipt_that_could_not_be_removed_is_not_written_down_twice(tmp_path, monkeypatch,
                                                                       bucket):
    other = start(tmp_path, bucket)
    token = interrupt(tmp_path, bucket, 1)
    passes(tmp_path, other, 2 * store.STALE_SECONDS)
    name = name_of(token)
    unlink = os.unlink
    with monkeypatch.context() as stuck:
        def held(path, *args, **kwargs):
            if os.path.basename(str(path)) == name:
                raise PermissionError(errno.EACCES, "the file is held")
            return unlink(path, *args, **kwargs)

        stuck.setattr(os, "unlink", held)
        stuck.setattr(os, "remove", held)
        for _ in range(3):
            age(tmp_path, store.VOID_SECONDS + store.STALE_SECONDS)
            try:
                maintain(other)
            except EngineError:
                pass            # a bucket says that a receipt could not be removed
        # Both are there, and either is the answer.
        assert receipts(tmp_path) == {name: VOID}
        assert [names_in(data) for data in records(tmp_path).values()] == [[name]]
        assert other.resolve("t", token) is False
    passes(tmp_path, other, store.VOID_SECONDS + store.STALE_SECONDS)
    assert receipts(tmp_path) == {}
    assert [names_in(data) for data in records(tmp_path).values()] == [[name]]
    assert other.resolve("t", token) is False


@pytest.mark.parametrize("bucket", PLACES)
def test_a_void_receipt_whose_segment_is_still_stored_is_not_put_away(tmp_path, monkeypatch,
                                                                      bucket):
    other = start(tmp_path, bucket)
    token = interrupt(tmp_path, bucket, 1)
    with monkeypatch.context() as kept:
        # The segment of the cancelled publication cannot be removed.
        kept.setattr(store.IndexFolder, "_delete", lambda self, segments: None)
        kept.setattr(remote.IndexBucket, "_delete", lambda self, segments: None)
        passes(tmp_path, other, 2 * store.STALE_SECONDS)
        passes(tmp_path, other, TEN_YEARS, times=3)
        assert len(segments(tmp_path)) == 1
        # Its receipt stays beside it: without it the segment would look like one
        # whose receipt was lost, which `repair` can be told to take into the index.
        assert receipts(tmp_path) == {name_of(token): VOID} and records(tmp_path) == {}
        assert other._folder("t").survey().unacked == []
        assert other.resolve("t", token) is False
        assert ids(other) == [] and count(other).meta["exact"]
    # Once the segment can be removed, it goes, and then the receipt is put away.
    passes(tmp_path, other, TEN_YEARS, times=3)
    assert segments(tmp_path) == [] and receipts(tmp_path) == {}
    assert [names_in(data) for data in records(tmp_path).values()] == [[name_of(token)]]
    assert other.resolve("t", token) is False


@pytest.mark.parametrize("bucket", PLACES)
def test_a_record_whose_last_writer_died_in_the_middle_of_a_name_is_gone_on_with(tmp_path,
                                                                                bucket):
    other = start(tmp_path, bucket)
    first = interrupt(tmp_path, bucket, 1)
    put_away(tmp_path, bucket, other, first)
    second = interrupt(tmp_path, bucket, 2)
    passes(tmp_path, other, 2 * store.STALE_SECONDS)
    # A writer of the record died after a part of the second name.
    (path,) = (tmp_path / "data").rglob(RECORD + "*")
    torn = name_of(second)[:-3]
    with open(str(path), "ab") as record:
        record.write(torn.encode("ascii"))
    # Half a name is no proof of anything; the receipt is still there and is.
    assert other._folder("t")._voided(torn, second["uid"]) is False
    assert other.resolve("t", second) is False and other.resolve("t", first) is False
    passes(tmp_path, other, store.VOID_SECONDS + store.STALE_SECONDS)
    assert receipts(tmp_path) == {}
    assert names_in(path.read_bytes()) == [name_of(first), torn + "?", name_of(second)]
    assert other.resolve("t", second) is False and other.resolve("t", first) is False
    assert other._folder("t")._voided(torn, second["uid"]) is False


@pytest.mark.parametrize("bucket", PLACES)
def test_a_record_that_cannot_be_read_is_no_answer_and_no_wrong_one(tmp_path, monkeypatch,
                                                                    bucket):
    other, token = put_away_after_a_sweep(tmp_path, bucket)
    real = builtins.open

    def unreadable(file, *args, **kwargs):
        if os.path.basename(str(file)).startswith(RECORD):
            raise OSError(errno.EIO, "input/output error")
        return real(file, *args, **kwargs)

    with monkeypatch.context() as broken:
        broken.setattr(builtins, "open", unreadable)
        for ask in READERS:
            assert ask(other, token) is None
    for ask in READERS:
        assert ask(other, token) is False


@pytest.mark.parametrize("bucket", PLACES)
def test_a_look_at_the_index_does_not_read_the_record(tmp_path, monkeypatch, bucket):
    other, token = put_away_after_a_sweep(tmp_path, bucket)
    made = publish(other, 2)
    opened = []
    real = builtins.open

    def counted(file, *args, **kwargs):
        if os.path.basename(str(file)).startswith(RECORD):
            opened.append(str(file))
        return real(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", counted)
    assert ids(other) == ["2"]
    other.ingest("t", [event(3)])
    other.compact("t")
    passes(tmp_path, other, 2 * store.STALE_SECONDS)
    other._folder("t").survey()
    assert ids(open_engine(tmp_path, bucket, "later")) == ["2", "3"]
    # Nor does a question about a publication the index holds.
    assert other.resolve("t", made) is True
    assert opened == []
    # It is read once, by whoever asks about a publication the index has no trace of.
    assert other.resolve("t", token) is False
    assert len(opened) == 1


@pytest.mark.parametrize("bucket", PLACES)
def test_a_record_of_many_names_is_one_name_in_the_listing(tmp_path, monkeypatch, bucket):
    other, token = put_away_after_a_sweep(tmp_path, bucket)
    (path,) = (tmp_path / "data").rglob(RECORD + "*")
    others = [receipt.name_of("%013x-%012x" % (number, number), 455, token["uid"])
              for number in range(MANY)]
    with open(str(path), "ab") as record:
        record.write(receipt.voided_lines(others, b"\n"))
    size = path.stat().st_size
    assert size > MANY * len(name_of(token))
    monkeypatch.setattr(receipt, "VOIDED_BLOCK", SMALL_BLOCK)
    # However many there are: one more name in the index than its settings, its lock
    # and its commit record make, and no more receipts.
    assert len(list((tmp_path / "data").rglob(RECORD + "*"))) == 1 and receipts(tmp_path) == {}
    assert other.resolve("t", token) is False
    for number in (0, 1, MANY // 3, MANY - 1):
        asked = dict(token, segment="%013x-%012x" % (number, number), size=455)
        assert other.resolve("t", asked) is False
    assert other.resolve("t", dict(token, segment="%013x-%012x" % (MANY, MANY), size=455)) is None
    assert other.resolve("t", dict(token, size=token["size"] + 1)) is None
    # One more is added at its end.
    second = interrupt(tmp_path, bucket, 2)
    put_away(tmp_path, bucket, other, second)
    assert path.stat().st_size == size + len(name_of(second)) + 1
    assert path.read_bytes().endswith(b"\n" + name_of(second).encode("ascii") + b"\n")
    assert other.resolve("t", second) is False and other.resolve("t", token) is False


@pytest.mark.parametrize("bucket", PLACES)
def test_the_record_goes_with_the_index(tmp_path, bucket):
    other, token = put_away_after_a_sweep(tmp_path, bucket)
    (old,) = records(tmp_path)
    other.delete_index("t")
    assert records(tmp_path) == {}
    other.create_index("t")
    # The next index of the name has a record of its own, under its own identity.
    again = interrupt(tmp_path, bucket, 1)
    put_away(tmp_path, bucket, other, again)
    (new, data), = records(tmp_path).items()
    assert new != old and names_in(data) == [name_of(again)]
    assert other.resolve("t", again) is False
    assert other.resolve("t", token) is False      # an index that is gone


@pytest.mark.parametrize("stored", [True, False])
def test_a_void_receipt_the_listing_leaves_out_is_asked_for_by_its_name(tmp_path, monkeypatch,
                                                                        stored):
    """A shared folder can list an index without a file that is in it. The question
    about a publication knows the name of its receipt, and asks for it."""
    other = start(tmp_path, False)
    token = interrupt(tmp_path, False, 1)
    assert other.resolve("t", token) is False
    if not stored:
        passes(tmp_path, other, 2 * store.STALE_SECONDS)
    assert len(segments(tmp_path)) == stored and receipts(tmp_path) == {name_of(token): VOID}
    folder = os.path.realpath(other._folder("t").path)
    real = os.listdir

    def listed(path="."):
        names = real(path)
        if os.path.realpath(str(path)) != folder:
            return names
        return [name for name in names if name != name_of(token)]

    monkeypatch.setattr(os, "listdir", listed)
    for ask in READERS:
        assert ask(other, token) is False
    assert ids(other) == [] and count(other).meta["exact"]


def test_a_record_another_sweep_wrote_meanwhile_keeps_the_names_of_both(tmp_path, monkeypatch):
    other = start(tmp_path, True)
    token = interrupt(tmp_path, True, 1)
    passes(tmp_path, other, 2 * store.STALE_SECONDS)
    foreign = receipt.name_of("0000000000001-000000000001", 455, token["uid"])
    put = remote.Bucket.put_if_absent
    calls = []

    def late(self, key, data):
        if RECORD in key and not calls:
            # Another holder of the lease, which lost it, writes its record first.
            calls.append(key)
            assert put(self, key, receipt.voided_lines([foreign], b"")) is True
        return put(self, key, data)

    monkeypatch.setattr(remote.Bucket, "put_if_absent", late)
    passes(tmp_path, other, store.VOID_SECONDS + store.STALE_SECONDS)
    assert len(calls) == 1 and receipts(tmp_path) == {}
    assert [names_in(data) for data in records(tmp_path).values()] == [[foreign, name_of(token)]]
    assert other.resolve("t", token) is False


def test_a_bucket_that_cannot_write_on_a_condition_keeps_the_record_by_its_lease(
        tmp_path, monkeypatch):
    other = start(tmp_path, True)
    first = interrupt(tmp_path, True, 1)
    passes(tmp_path, other, 2 * store.STALE_SECONDS)
    name = receipt.voided_name(first["uid"])
    absent, match = remote.Bucket.put_if_absent, remote.Bucket.put_if_match
    monkeypatch.setattr(remote.Bucket, "put_if_absent", lambda self, key, data: (
        None if key.endswith(name) else absent(self, key, data)))
    monkeypatch.setattr(remote.Bucket, "put_if_match", lambda self, key, data, tag: (
        None if key.endswith(name) else match(self, key, data, tag)))
    passes(tmp_path, other, store.VOID_SECONDS + store.STALE_SECONDS)
    second = interrupt(tmp_path, True, 2)
    put_away(tmp_path, True, other, second)
    assert receipts(tmp_path) == {}
    assert [names_in(data) for data in records(tmp_path).values()] \
        == [[name_of(first), name_of(second)]]
    assert other.resolve("t", first) is False and other.resolve("t", second) is False


def test_where_a_void_receipt_proves_nothing_alone_it_is_removed_as_before(tmp_path,
                                                                           monkeypatch):
    # Without a lock on the inode of a reservation a void receipt may have been made
    # beside a receipt that a commit has since retired: it is believed only beside
    # its segment, and no record of it would be read.
    monkeypatch.setattr(store, "fcntl", None)
    other = start(tmp_path, False)
    token = interrupt(tmp_path, False, 1)
    assert other.resolve("t", token) is False
    passes(tmp_path, other, 2 * store.STALE_SECONDS)
    passes(tmp_path, other, store.VOID_SECONDS + store.STALE_SECONDS)
    assert receipts(tmp_path) == {} and records(tmp_path) == {}
    assert other.resolve("t", token) is None


# -- the record itself ---------------------------------------------------------------


def test_the_record_is_named_for_the_identity_of_its_index():
    assert receipt.voided_name("0123456789abcdef") == RECORD + ".0123456789abcdef"
    assert receipt.voided_name(None) == RECORD
    assert receipt.voided_name("0123456789abcdef") != receipt.voided_name("fedcba9876543210")
    # It is no receipt, no commit record and no segment: a look passes it by.
    for uid in ("0123456789abcdef", None):
        name = receipt.voided_name(uid)
        assert receipt.parts_of(name) is None and store.number_of(name) is None
        assert not name.endswith(store.SUFFIX) and not name.endswith(".tmp")


def test_a_record_is_whole_lines_and_only_a_whole_line_is_a_name():
    first = receipt.voided_lines(["added.b.2.t", "added.a.1.t", "added.b.2.t"], b"")
    assert first == b"\nadded.a.1.t\nadded.b.2.t\n"
    more = first + receipt.voided_lines(["added.c.3.t"], first[-1:])
    assert more == b"\nadded.a.1.t\nadded.b.2.t\nadded.c.3.t\n"
    for name in ("added.a.1.t", "added.b.2.t", "added.c.3.t"):
        assert receipt.voided_has(more, name) and receipt.voided_in(io.BytesIO(more).read, name)
    for name in ("added.a.1", "dded.a.1.t", "added.a.1.t\n", "added.d.4.t", ""):
        assert not receipt.voided_has(more, name), name
        assert not receipt.voided_in(io.BytesIO(more).read, name), name
    assert receipt.voided_among(io.BytesIO(more), ["added.c.3.t", "added.a.1", "added.z.9.t",
                                                   "added.a.1.t"]) \
        == {"added.a.1.t", "added.c.3.t"}
    # A piece of a name, left by a writer that died, is closed and is no name.
    torn = more + b"added.d.4"
    assert not receipt.voided_has(torn, "added.d.4")
    assert receipt.voided_among(io.BytesIO(torn), ["added.d.4"]) == set()
    mended = torn + receipt.voided_lines(["added.d.4.t"], torn[-1:])
    assert mended == more + b"added.d.4?\nadded.d.4.t\n"
    assert not receipt.voided_has(mended, "added.d.4")
    assert receipt.voided_has(mended, "added.d.4.t")
    # So is a whole name whose line was not ended.
    unended = more + b"added.d.4.t"
    assert not receipt.voided_has(unended, "added.d.4.t")
    assert not receipt.voided_in(io.BytesIO(unended).read, "added.d.4.t")


@pytest.mark.parametrize("block", [1, 2, 7, 64, 4096])
def test_a_name_that_lies_across_two_blocks_of_the_record_is_found(monkeypatch, block):
    names = ["added.%013x-%012x.455.0123456789abcdef" % (number, number) for number in range(200)]
    data = receipt.voided_lines(names, b"")
    monkeypatch.setattr(receipt, "VOIDED_BLOCK", block)
    for name in names[:3] + names[97:103] + names[-3:]:
        assert receipt.voided_in(io.BytesIO(data).read, name)
        assert not receipt.voided_in(io.BytesIO(data).read, name[:-1])
        assert not receipt.voided_in(io.BytesIO(data).read, name[1:])
    assert not receipt.voided_in(io.BytesIO(b"").read, names[0])


def test_what_a_cancellation_costs_is_its_name_and_one_byte():
    name = receipt.name_of("001a2c733a772-add7b075f4b4", 655, "d5452366ff6c550a")
    assert len(receipt.voided_lines([name], b"\n")) == len(name) + 1 == 54
    # The longest a name gets for a segment under 10 GB in an index with an identity.
    longest = receipt.name_of("001a2c733a772-add7b075f4b4", 10 ** 10 - 1, "d5452366ff6c550a")
    assert len(longest) + 1 == 61


def test_the_age_at_which_a_receipt_is_put_away_is_no_setting_of_its_own(monkeypatch):
    # It changes where the proof is kept and nothing that anyone is told: it is the
    # time a segment without a receipt is kept, and no variable of its own.
    assert store.VOID_SECONDS == store.UNACKED_SECONDS
    assert not hasattr(store, "VOID_VARIABLE") and not hasattr(store, "_void_seconds")
    assert not [name for name in vars(store).values()
                if isinstance(name, str) and name.startswith("TRAILGREP_") and "VOID" in name]
