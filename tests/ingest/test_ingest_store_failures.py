"""A read that failed because of the store is told apart from one that failed because
of what the object holds (`pipeline.ObjectError.store`, `runner.ObjectResult.store_failed`).

A review found that an ingest node gave a file up for good after three reads that
failed for any reason, also when the store was away for some seconds. To do better a
caller has to know which kind of failure it was. The runner counts every failed read
as before unless it is told not to (`retry_store_failures`): a connection is paced by
its poll interval and still gives a file up after three failures of either kind.
"""

import pytest

from trailgrep.ingest.pipeline import IndexRule, ObjectError, ObjectReplaced, process_object
from trailgrep.ingest.runner import DONE, FAILED, IngestRunner, MemoryFileState
from trailgrep.objstore import InvalidKey, LocalStore, ObjectChanged, open_listed

from test_ingest_support import RecordingEngine, cloudtrail_file, sample_event

STEPS = [{"type": "extract_timestamp", "fields": ["eventTime"]}]
KEY = "trail/2026/12/20/file.json.gz"


def rule(**fields):
    values = dict(id="r1", name="Trail", index="trail", source_type="test:runner",
                  prefix="trail/", format="cloudtrail", compression="auto", steps=STEPS)
    values.update(fields)
    return IndexRule(**values)


class Breaks(object):
    """A stream that hands out its first `left` bytes and then fails as a connection
    does that was reset."""

    def __init__(self, stream, left):
        self.stream = stream
        self.left = left

    def read(self, size=-1):
        if self.left <= 0:
            raise ConnectionResetError("the connection was reset")
        data = self.stream.read(self.left if size is None or size < 0
                                else min(size, self.left))
        self.left -= len(data)
        return data

    def close(self):
        self.stream.close()


class Source(object):
    """A store in front of a folder that can fail the way a store does.

    down: opening any object raises this. cut: bytes of an object that arrive before
    its stream breaks off. after: what asking about the object after the read raises.
    """

    def __init__(self, store, down=None, cut=None, after=None):
        self.store = store
        self.down = down
        self.cut = cut
        self.after = after
        self.opened = 0

    def list(self, prefix=""):
        return self.store.list(prefix)

    def open_listed(self, info):
        self.opened += 1
        if self.down is not None:
            raise self.down
        stream, confirm = open_listed(self.store, info)
        if self.cut is not None:
            stream = Breaks(stream, self.cut)
        if self.after is not None:
            def confirm():
                raise self.after
        return stream, confirm


def plain(events=50, start=0):
    """A CloudTrail file that was stored unpacked: the reader hands its records out
    as the bytes arrive, so a stream that breaks off leaves a known start of it."""
    import json
    return json.dumps({"Records": [sample_event(start + number)
                                   for number in range(events)]}).encode("utf-8")


def put(tmp_path, data):
    store = LocalStore(str(tmp_path / "store"))
    store.put(KEY, data)
    return store, next(iter(store.list("trail/")))


def failure(source, info):
    """How many events an object gave before it failed, and the error."""
    count = 0
    with pytest.raises(ObjectError) as caught:
        for _ in process_object(source, info, rule()):
            count += 1
    return count, caught.value


# -- which kind of failure it was ------------------------------------------------------


@pytest.mark.parametrize("error", [
    ConnectionError("the store did not answer"), TimeoutError("timed out"),
    PermissionError(13, "Permission denied"), FileNotFoundError(2, "No such file"),
    RuntimeError("503 Slow Down")])
def test_an_object_that_cannot_be_opened_is_a_failure_of_the_store(tmp_path, error):
    store, info = put(tmp_path, cloudtrail_file([sample_event(1)]))
    count, err = failure(Source(store, down=error), info)
    assert count == 0 and err.store is True
    assert "cannot open %s" % KEY in str(err) and type(error).__name__ in str(err)


def test_a_key_the_store_does_not_take_is_not_a_failure_of_the_store(tmp_path):
    """Asking again gives the same: it is a matter of the object, and is given up."""
    store, info = put(tmp_path, cloudtrail_file([sample_event(1)]))
    count, err = failure(Source(store, down=InvalidKey("invalid object key")), info)
    assert count == 0 and err.store is False


def test_bytes_that_stop_coming_are_a_failure_of_the_store(tmp_path):
    data = plain(50)
    store, info = put(tmp_path, data)
    count, err = failure(Source(store, cut=len(data) * 6 // 10), info)
    assert 0 < count < 50, "what arrived before the break was handed out"
    assert err.store is True and "ConnectionResetError" in str(err)
    # Packed, the same break is met inside the decoder: still the store.
    store, info = put(tmp_path, cloudtrail_file([sample_event(number) for number in range(50)]))
    count, err = failure(Source(store, cut=100), info)
    assert count == 0 and err.store is True


def test_bytes_that_cannot_be_decoded_are_not_a_failure_of_the_store(tmp_path):
    whole = cloudtrail_file([sample_event(number) for number in range(300)])
    store, info = put(tmp_path, whole[:len(whole) // 2])        # the object itself is cut
    count, err = failure(Source(store), info)
    assert err.store is False and "EOFError" in str(err)
    store, info = put(tmp_path, whole[:40] + b"not what gzip writes" * 40)
    count, err = failure(Source(store), info)
    assert err.store is False and "cannot read %s" % KEY in str(err)


def test_a_store_that_cannot_be_asked_after_the_read_is_a_failure_of_the_store(tmp_path):
    """A store that cannot hold a read to the listing is asked about the object once
    more after its last event. When that fails nothing says the object was the listed
    one: the read failed, and not because of what the object holds."""
    store, info = put(tmp_path, cloudtrail_file([sample_event(number) for number in range(5)]))
    count, err = failure(Source(store, after=ConnectionError("gone")), info)
    assert count == 5 and err.store is True


def test_an_object_that_was_replaced_is_still_told_as_replaced(tmp_path):
    store, info = put(tmp_path, cloudtrail_file([sample_event(1)]))
    for source in (Source(store, down=ObjectChanged(info.key, info.etag)),
                   Source(store, after=ObjectChanged(info.key, info.etag))):
        with pytest.raises(ObjectReplaced) as caught:
            list(process_object(source, info, rule()))
        assert caught.value.store is False


def test_an_error_without_the_word_is_not_one_of_the_store():
    assert ObjectError("cannot read it").store is False
    assert ObjectError("cannot open it", store=True).store is True
    assert str(ObjectError("cannot open it", store=True)) == "cannot open it"


# -- what the runner makes of it -------------------------------------------------------


def results_of(runner):
    seen = []
    runner.on_object = seen.append
    return seen


def test_the_result_says_that_the_store_failed(tmp_path):
    store, info = put(tmp_path, cloudtrail_file([sample_event(number) for number in range(5)]))
    source = Source(store, down=ConnectionError("away"))
    runner = IngestRunner(source, RecordingEngine(), [rule()], MemoryFileState())
    seen = results_of(runner)
    assert runner.run_once().failed == 1
    assert (seen[0].status, seen[0].store_failed) == (FAILED, True)
    source.down = None
    assert runner.run_once().objects == 1
    assert (seen[1].status, seen[1].store_failed) == (DONE, False)
    # A damaged object is a failure, and not one of the store.
    whole = cloudtrail_file([sample_event(number) for number in range(300)])
    store, info = put(tmp_path, whole[:len(whole) // 2])
    runner = IngestRunner(Source(store), RecordingEngine(), [rule()], MemoryFileState())
    seen = results_of(runner)
    runner.run_once()
    assert (seen[0].status, seen[0].store_failed) == (FAILED, False)


def test_a_runner_counts_every_failed_read_unless_it_is_told_not_to(tmp_path):
    """As before: three reads that failed, of either kind, and the object is left. A
    connection relies on it (it shows the file as given up)."""
    store, info = put(tmp_path, cloudtrail_file([sample_event(number) for number in range(5)]))
    source = Source(store, down=ConnectionError("away"))
    state = MemoryFileState()
    runner = IngestRunner(source, RecordingEngine(), [rule()], state, max_attempts=3)
    for attempt in (1, 2, 3):
        assert runner.run_once().failed == 1
        assert state.get("r1", info.key, info.etag).attempts == attempt
    source.down = None
    assert runner.run_once().objects == 0 and source.opened == 3


def test_a_runner_that_is_told_so_uses_up_no_attempt_on_a_store_that_failed(tmp_path):
    """Never: an object that no run reads any more because the store was away."""
    store, info = put(tmp_path, cloudtrail_file([sample_event(number) for number in range(5)]))
    source = Source(store, down=ConnectionError("away"))
    engine, state = RecordingEngine(), MemoryFileState()
    runner = IngestRunner(source, engine, [rule()], state, max_attempts=3,
                          retry_store_failures=True)
    seen = results_of(runner)
    for _ in range(7):
        totals = runner.run_once()
        assert (totals.objects, totals.failed) == (0, 1), "it is counted as a failed read"
    record = state.get("r1", info.key, info.etag)
    assert (record.status, record.attempts) == (FAILED, 0) and source.opened == 7
    assert "ConnectionError" in record.error
    assert [result.attempts for result in seen] == [0] * 7
    source.down = None
    assert runner.run_once().objects == 1
    assert sorted(event["sequence"] for event in engine.events()) == list(range(5))
    assert state.get("r1", info.key, info.etag).status == DONE


def test_a_damaged_object_is_given_up_whatever_the_runner_is_told(tmp_path):
    whole = cloudtrail_file([sample_event(number) for number in range(300)])
    store, info = put(tmp_path, whole[:len(whole) // 2])
    source = Source(store)
    state = MemoryFileState()
    runner = IngestRunner(source, RecordingEngine(), [rule()], state, max_attempts=3,
                          retry_store_failures=True)
    for attempt in (1, 2, 3):
        assert runner.run_once().failed == 1
        assert state.get("r1", info.key, info.etag).attempts == attempt
    assert runner.run_once().failed == 0 and source.opened == 3


def test_a_store_that_failed_does_not_give_back_the_attempts_a_damaged_read_used(tmp_path):
    """The two kinds are counted apart: reads the store failed between two reads of
    damaged bytes neither add to the attempts nor start them again."""
    whole = cloudtrail_file([sample_event(number) for number in range(300)])
    store, info = put(tmp_path, whole[:len(whole) // 2])
    source = Source(store)
    state = MemoryFileState()
    runner = IngestRunner(source, RecordingEngine(), [rule()], state, max_attempts=3,
                          retry_store_failures=True)
    runner.run_once()
    source.down = TimeoutError("timed out")
    runner.run_once()
    runner.run_once()
    assert state.get("r1", info.key, info.etag).attempts == 1
    source.down = None
    runner.run_once()
    runner.run_once()
    assert state.get("r1", info.key, info.etag).attempts == 3
    assert runner.run_once().failed == 0, "given up after three reads of damaged bytes"


def test_a_read_that_broke_off_goes_on_after_the_events_that_were_sent(tmp_path):
    data = plain(50)
    store, info = put(tmp_path, data)
    source = Source(store, cut=len(data) * 6 // 10)
    engine, state = RecordingEngine(), MemoryFileState()
    runner = IngestRunner(source, engine, [rule()], state, retry_store_failures=True)
    totals = runner.run_once()
    sent = engine.count()
    assert totals.failed == 1 and 0 < sent < 50
    assert state.get("r1", info.key, info.etag).events == sent
    assert runner.run_once().events == 0, "nothing of it is sent twice"
    source.cut = None
    totals = runner.run_once()
    assert (totals.objects, totals.events) == (1, 50 - sent)
    assert [event["sequence"] for event in engine.events()] == list(range(50))
