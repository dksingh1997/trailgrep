"""A tidy that fails after the events of a call were stored does not fail the call.

`ChunkEngine.ingest` writes its segments, and then tidies the index: it merges small
segments, removes replaced ones, names new segments in the commit record and writes
the footers object. Whatever that tidy fails with, the events are stored. A call
that raised then told its caller the opposite, and every caller sends the events of
a failed call again: they were stored twice. So the call answers with what it
stored, and the failed round is counted, said in the log and tried again by the
next one.
"""

import errno
import gzip
import json
import logging
import pickle

import pytest

from trailgrep import measurements
from trailgrep.cluster import telemetry
from trailgrep.connections.metering import MeteredEngine
from trailgrep.engine import EngineError
from trailgrep.engine.chunk import maintain
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.contract import exact_total
from trailgrep.ingest.pipeline import IndexRule
from trailgrep.ingest.runner import DONE, IngestRunner, MemoryFileState
from trailgrep.objstore import LocalStore
from trailgrep.sysindex.writer import Writer

COUNTER = "writer_maintenance_failures_total"
LOGGER = "trailgrep.engine.chunk.engine"
PER = 5
#: Calls after which the next one that stores events sets a merge off.
SHORT = maintain.COMPACT_AT - 1


def events(number, count=PER):
    return [{"_time": "2026-12-20T00:00:%02dZ" % (item % 60,), "_id": "%d-%d" % (number, item),
             "batch": number, "item": item} for item in range(count)]


def held(engine, name="trail"):
    return exact_total(engine.search([name], {"size": 0, "track_total_hits": True,
                                              "query": {"match_all": {}}}))


def ids(engine, name="trail"):
    found = engine.search([name], {"size": 1000, "query": {"match_all": {}}})
    return sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"])


def failures(role="writer"):
    """How many rounds of maintenance this process has counted as failed."""
    for name, _, values in measurements.snapshot(role):
        if name == COUNTER:
            return values.get((), 0)
    return 0


def said(caplog):
    return [record for record in caplog.records if record.name == LOGGER]


def no_room(*args, **kwargs):
    raise OSError(errno.ENOSPC, "No space left on device")


@pytest.fixture
def engine(tmp_path):
    made = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
    made.create_index("trail")
    yield made
    made.close()


def break_tidy(engine, monkeypatch, step, fault):
    """Have one step of the tidy be due and fail with `fault["error"]` (None: it works),
    in the tidy alone: what stores the events before it reads the same folder. Returns
    the list the failed steps are added to."""
    real = engine._tidy
    failed = []

    def broken(*args, **kwargs):
        failed.append(step)
        raise fault["error"]

    def tidy(folder):
        with monkeypatch.context() as patch:
            patch.setattr(folder, "seal_due", lambda *args, **kwargs: True)
            patch.setattr(folder, "footers_due", lambda *args, **kwargs: True)
            if fault["error"] is not None:
                patch.setattr(folder, step, broken)
            return real(folder)

    monkeypatch.setattr(engine, "_tidy", tidy)
    return failed


def gather(engine, calls=SHORT):
    """Small segments, one short of a merge."""
    for number in range(calls):
        assert engine.ingest("trail", events(number)) == {"ingested": PER, "rejected": 0}
    assert len(engine._folder("trail").live()) == calls


# --------------------------------------------------------------------------- the call


@pytest.mark.parametrize("error", [
    OSError(errno.ENOSPC, "No space left on device"),
    MemoryError("no memory for the merge"),
    ValueError("a chunk that cannot be read"),
    RuntimeError("the library gave up"),
], ids=["disk-full", "memory", "damaged-chunk", "library"])
def test_a_merge_that_fails_does_not_fail_the_call_that_stored_the_events(
        engine, monkeypatch, caplog, error):
    gather(engine)

    def broken(*args, **kwargs):
        raise error

    monkeypatch.setattr(maintain, "_merge", broken)
    before = failures()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert engine.ingest("trail", events(SHORT)) == {"ingested": PER, "rejected": 0}
    assert held(engine) == (SHORT + 1) * PER
    assert failures() == before + 1
    record, = said(caplog)
    assert record.levelno == logging.ERROR
    assert "index trail failed (%s: " % (type(error).__name__,) in record.getMessage()
    assert "It came from:" in record.getMessage() and "in broken" in record.getMessage()


def test_the_next_round_tries_the_merge_again(engine, monkeypatch):
    gather(engine)
    with monkeypatch.context() as patch:
        patch.setattr(maintain, "_merge", no_room)
        engine.ingest("trail", events(SHORT))
        assert len(engine._folder("trail").live()) == SHORT + 1      # nothing was merged
    before = failures()
    assert engine.ingest("trail", events(SHORT + 1)) == {"ingested": PER, "rejected": 0}
    assert len(engine._folder("trail").live()) == 1                  # all of them, now
    assert failures() == before
    assert held(engine) == (SHORT + 2) * PER
    assert len(set(ids(engine))) == (SHORT + 2) * PER


@pytest.mark.parametrize("step", ["survey", "seal", "write_footers"])
def test_whatever_step_of_the_tidy_fails_the_call_answers(engine, monkeypatch, step):
    engine.ingest("trail", events(0))
    failed = break_tidy(engine, monkeypatch, step,
                        {"error": OSError(errno.ENOSPC, "No space left on device")})
    before = failures()
    assert engine.ingest("trail", events(1)) == {"ingested": PER, "rejected": 0}
    assert failed == [step], "the step was reached, and failed"
    assert failures() == before + 1
    assert held(engine) == 2 * PER


def test_a_round_the_engine_gives_up_by_itself_is_no_failure(engine, monkeypatch, caplog):
    """As before: writers that work at once get in each other's way, and a store does
    not always answer. The engine gives such a round up (`EngineError`) and the next
    one tries again. Counted, they would be a count that rises on a fleet where
    nothing is wrong."""
    failed = break_tidy(engine, monkeypatch, "survey", {"error": EngineError(
        "chunk engine: the segments of the index trail keep changing")})
    before = failures()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert engine.ingest("trail", events(0)) == {"ingested": PER, "rejected": 0}
    assert failed == ["survey"] and failures() == before and said(caplog) == []


def test_a_call_that_is_interrupted_while_it_tidies_says_what_it_stored(engine, monkeypatch):
    """Ctrl-C is no failure of the tidy and is not kept from the caller. The events
    are stored all the same, and the error says so, as every error of `ingest` does."""
    def interrupted(folder):
        raise KeyboardInterrupt()

    monkeypatch.setattr(engine, "_tidy", interrupted)
    before = failures()
    with pytest.raises(KeyboardInterrupt) as caught:
        engine.ingest("trail", events(0) + [{"no": "time"}])
    assert (caught.value.accepted, caught.value.rejected) == (PER + 1, 1)
    assert failures() == before
    monkeypatch.undo()
    assert held(engine) == PER


def test_a_failure_that_stays_is_said_once_and_so_is_its_end(engine, monkeypatch, caplog):
    """Every failed round is counted. A log on a disk that is full gets one entry for
    the failure and one when it is over, not one for every request."""
    fault = {"error": OSError(errno.ENOSPC, "No space left on device")}
    break_tidy(engine, monkeypatch, "seal", fault)
    before = failures()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        for number in range(4):
            assert engine.ingest("trail", events(number))["ingested"] == PER
        first, = said(caplog)
        assert first.levelno == logging.ERROR and "No space left" in first.getMessage()
        assert failures() == before + 4
        # The same kind of failure with other words is the same failure.
        fault["error"] = OSError(errno.ENOSPC, "No space left on device", "/another/file")
        engine.ingest("trail", events(4))
        assert len(said(caplog)) == 1 and failures() == before + 5
        # Another kind is another entry.
        fault["error"] = RuntimeError("the library gave up")
        engine.ingest("trail", events(5))
        assert len(said(caplog)) == 2 and "gave up" in said(caplog)[1].getMessage()
        caplog.clear()
        # A round the engine gave up by itself is not one that went through.
        fault["error"] = EngineError("chunk engine: the segments of the index trail keep "
                                     "changing")
        engine.ingest("trail", events(6))
        assert said(caplog) == [] and failures() == before + 6
        fault["error"] = None
        engine.ingest("trail", events(7))
        engine.ingest("trail", events(8))
    # Said once, and where a log that keeps warnings shows it.
    over, = said(caplog)
    assert over.levelno == logging.WARNING and "trail works again" in over.getMessage()
    assert failures() == before + 6
    assert held(engine) == 9 * PER


@pytest.mark.parametrize("error", [
    RuntimeError("GET https://lake.example/logs/t?sv=2026&sig=AbCdEf0123456789xyz was refused"),
    OSError("cannot write s3://reader:AbCdEf0123456789xyz@bucket/lake/t/segment"),
], ids=["signed-request", "address-with-a-password"])
def test_what_looks_like_a_credential_in_the_error_is_not_written_to_the_log(
        engine, monkeypatch, caplog, error):
    """A store names its requests in its errors, signed ones too."""
    break_tidy(engine, monkeypatch, "seal", {"error": error})
    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert engine.ingest("trail", events(0)) == {"ingested": PER, "rejected": 0}
    record, = said(caplog)
    assert "AbCdEf0123456789xyz" not in caplog.text
    assert "[hidden]" in record.getMessage() and "lake" in record.getMessage()


def test_only_a_round_that_did_what_was_due_ends_a_failure(engine, monkeypatch, caplog):
    """A round that finds nothing due, or the lock of the index taken by another
    writer, has not shown that the tidy works."""
    engine.ingest("trail", events(0))
    folder = engine._folder("trail")
    assert engine._tidy(folder) is True or engine._tidy(folder) is False
    with caplog.at_level(logging.INFO, logger=LOGGER):
        with monkeypatch.context() as patch:
            patch.setattr(engine, "_tidy", no_room)
            engine.ingest("trail", events(1))
        assert len(said(caplog)) == 1
        with monkeypatch.context() as patch:
            patch.setattr(folder, "seal_due", lambda *args, **kwargs: False)
            patch.setattr(folder, "footers_due", lambda *args, **kwargs: False)
            assert engine._tidy(folder) is False                      # nothing is due
            engine.ingest("trail", events(2))
        other = ChunkEngine(engine.root if engine.bucket is None else engine.bucket.url,
                            scan_workers=0)
        with other._folder("trail").locked() as taken:
            assert taken
            with monkeypatch.context() as patch:
                patch.setattr(folder, "seal_due", lambda *args, **kwargs: True)
                assert engine._tidy(folder) is False                  # another writer is at it
                engine.ingest("trail", events(3))
        other.close()
        assert len(said(caplog)) == 1, "nothing has shown that it works again"
        monkeypatch.setattr(folder, "seal_due", lambda *args, **kwargs: True)
        assert engine.ingest("trail", events(4)) == {"ingested": PER, "rejected": 0}
    assert "works again" in said(caplog)[-1].getMessage() and len(said(caplog)) == 2


def test_a_round_on_the_thread_of_a_worker_is_counted_and_said_too(tmp_path, monkeypatch,
                                                                    caplog):
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0, background_maintenance=True)
    engine.create_index("trail")
    monkeypatch.setattr(engine, "_tidy", no_room)
    before = failures()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert engine.ingest("trail", events(0)) == {"ingested": PER, "rejected": 0}
        engine.close()              # waits for the round that was handed over
    assert failures() == before + 1
    record, = said(caplog)
    assert record.levelno == logging.ERROR and "No space left" in record.getMessage()


def test_a_round_that_cannot_be_handed_over_and_fails_is_kept_from_the_call(tmp_path,
                                                                            monkeypatch):
    """An engine that was closed tidies in the call (tests/engine/test_chunk_background.py)."""
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0, background_maintenance=True)
    engine.create_index("trail")
    engine.close()
    monkeypatch.setattr(engine, "_tidy", no_room)
    before = failures()
    assert engine.ingest("trail", events(0)) == {"ingested": PER, "rejected": 0}
    assert failures() == before + 1


def test_a_copy_of_the_engine_in_another_process_keeps_them_too(engine, monkeypatch):
    copy = pickle.loads(pickle.dumps(engine))
    monkeypatch.setattr(copy, "_tidy", no_room)
    before = failures()
    assert copy.ingest("trail", events(0)) == {"ingested": PER, "rejected": 0}
    assert copy.ingest("trail", events(1)) == {"ingested": PER, "rejected": 0}
    assert failures() == before + 2
    copy.close()


def test_a_failure_before_the_events_are_stored_still_fails_the_call(engine, monkeypatch):
    """Only what comes after the events are stored is kept from the caller."""
    monkeypatch.setattr(type(engine._folder("trail")), "write", no_room)
    before = failures()
    with pytest.raises(OSError) as caught:
        engine.ingest("trail", events(0))
    assert (caught.value.accepted, caught.value.rejected) == (0, 0)
    assert failures() == before
    monkeypatch.undo()
    assert held(engine) == 0


# ------------------------------------------------------------------------- the callers


def _files(store, files=SHORT + 1):
    """Files of the shape the runner tests use: gzipped `{"Records": [...]}`."""
    for index in range(files):
        records = [{"eventTime": "2026-12-20T10:00:%02dZ" % (item,), "eventName": "GetUser",
                    "sequence": index * PER + item} for item in range(PER)]
        store.put("trail/2026/12/20/file-%03d.json.gz" % (index,),
                  gzip.compress(json.dumps({"Records": records}).encode("utf-8")))
    return files * PER


def _rule():
    return IndexRule(id="r1", name="Trail", index="trail", source_type="test:after-publish",
                     prefix="trail/", format="cloudtrail", compression="gzip",
                     steps=[{"type": "extract_timestamp", "fields": ["eventTime"]}])


def test_a_run_whose_merge_fails_goes_on_and_stores_no_event_twice(engine, tmp_path,
                                                                   monkeypatch):
    """`IngestRunner` is how files, pulled and pushed events, streams and backfills
    reach the engine. It sends the events of a failed request again."""
    store = LocalStore(str(tmp_path / "store"))
    wanted = _files(store)
    state = MemoryFileState()
    with monkeypatch.context() as patch:
        patch.setattr(maintain, "_merge", no_room)
        # One request for each file: the last one sets the merge off.
        totals = IngestRunner(store, engine, [_rule()], state, batch_events=PER).run_once()
    assert (totals.events, totals.failed) == (wanted, 0)
    assert held(engine) == wanted
    assert all(state.get("r1", info.key, info.etag).status == DONE for info in store.list("trail/"))
    again = IngestRunner(store, engine, [_rule()], state, batch_events=PER).run_once()
    assert again.events == 0 and held(engine) == wanted


def test_the_writer_of_the_built_in_indexes_does_not_send_a_stored_batch_again(engine,
                                                                               monkeypatch):
    engine.create_index("audit")
    writer = Writer(engine)
    with monkeypatch.context() as patch:
        patch.setattr(engine, "_tidy", no_room)
        for event in events(0):
            assert writer.add("audit", event)
        assert writer.flush() is True          # nothing is left waiting because of a failure
    assert writer.flush() is True
    stats = writer.stats()
    assert stats["indexes"]["audit"]["failures"] == 0
    assert held(engine, "audit") == PER


def test_a_request_that_is_stored_is_metered_once(engine, monkeypatch):
    """A request that raised was not billed, and was billed when it was sent again."""
    batches = []
    metered = MeteredEngine(engine, batches.append)
    monkeypatch.setattr(engine, "_tidy", no_room)
    assert metered.ingest("trail", events(0)) == {"ingested": PER, "rejected": 0}
    assert [batch.events for batch in batches] == [PER]


# -------------------------------------------------------------------------- the metric


def test_the_count_is_there_from_the_start_where_an_index_is_written():
    """An increase needs a sample before the first failure."""
    for role in ("writer", "planner"):
        counts = {name: (kind, values) for name, kind, values in measurements.snapshot(role)}
        assert counts[COUNTER][0] == "counter" and () in counts[COUNTER][1], role
    assert COUNTER not in {name for name, _, _ in measurements.snapshot("reader")} \
        or failures("reader") > 0


def test_a_writer_node_shows_the_count(monkeypatch):
    token = "metrics-read-only-test"
    monkeypatch.setenv(telemetry.TOKEN, token)
    node = telemetry.NodeMetrics("writer", lambda: {}, lambda: True)
    page = node.response("/metrics", "Bearer " + token)[2].decode()
    assert "\ntrailgrep_%s " % (COUNTER,) in page
    assert "# TYPE trailgrep_%s counter" % (COUNTER,) in page
