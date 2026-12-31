"""The gauge of pending receipts between two tries at a publication.

`TrailgrepPublicationStalled` holds while `trailgrep_writer_pending_receipts` is
above zero and nothing is committed. A worker that cannot settle a publication
gives its part back after every try. The gauge must not fall to zero in between,
or the alert never holds for the publication it is there for.
"""

import os
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from trailgrep.cluster import ingestnode, writerwatch  # noqa: E402
from trailgrep.cluster.ingestnode import Claimer  # noqa: E402
from trailgrep.engine import EngineError  # noqa: E402

from test_cluster_ingest import (Clock, Killed, fill, killed_claimer, one_part,  # noqa: E402
                                 engine_of, sequences)


class Away(object):
    """An engine that cannot say what became of a publication while `away`."""

    def __init__(self, engine):
        self.engine = engine
        self.away = True
        self.asked = 0

    def resolve(self, index, pending):
        self.asked += 1
        if self.away:
            raise EngineError("the store is away")
        return self.engine.resolve(index, pending)

    def __getattr__(self, name):
        return getattr(self.engine, name)


def interrupted(tmp_path):
    """A job whose holder was gone after its third request was accepted and before
    it could write that down: `(wanted, clock)`, with the lease run out."""
    wanted = fill(tmp_path)
    clock = Clock()
    claimer, engine, _ = killed_claimer(tmp_path, clock, after=[3])
    claimer.open()
    with pytest.raises(Killed):
        claimer._pass(ingestnode._new_report())
    assert engine.requests == 3
    clock.now += 70
    return wanted, clock


def one_try(claimer):
    """One pass, as `_run` takes it: its outcome, or "failed" for an error out of it."""
    report = ingestnode._new_report()
    try:
        return claimer._pass(report), report
    except Exception as err:  # noqa: BLE001 - what `_run` catches
        report["errors"].append(str(err))
        return ingestnode._FAILED, report


def test_a_publication_that_cannot_be_settled_stays_on_the_gauge_between_tries(tmp_path):
    wanted, clock = interrupted(tmp_path)
    watch = writerwatch.Watch(1, 60)
    engine = Away(engine_of(tmp_path))
    try:
        claimer = Claimer(one_part(tmp_path), threading.Event(), engine=engine, clock=clock,
                          monitor=watch.workers[0])
        claimer.open()
        for _ in range(3):
            outcome, report = one_try(claimer)
            assert outcome == ingestnode._FAILED, report["errors"]
            assert engine.asked, "the pass asked what became of the publication"
            stats = watch.stats()
            # The part is given back, and the publication is still not settled.
            assert stats["writer_partitions_held"] == 0
            assert stats["writer_pending_receipts"] == 1
            clock.now += 70
        engine.away = False
        while True:
            outcome, report = one_try(claimer)
            assert outcome in (ingestnode._WORKED, ingestnode._IDLE), report["errors"]
            if outcome == ingestnode._IDLE:
                break
        assert watch.stats()["writer_pending_receipts"] == 0
        assert sequences(tmp_path) == wanted
    finally:
        engine.close()


def test_what_another_holder_settled_leaves_the_gauge_at_the_next_pass(tmp_path):
    wanted, clock = interrupted(tmp_path)
    watch = writerwatch.Watch(1, 60)
    engine = Away(engine_of(tmp_path))
    try:
        claimer = Claimer(one_part(tmp_path), threading.Event(), engine=engine, clock=clock,
                          monitor=watch.workers[0])
        claimer.open()
        outcome, _ = one_try(claimer)
        assert outcome == ingestnode._FAILED
        assert watch.stats()["writer_pending_receipts"] == 1
        clock.now += 70
        # Another node finishes the job. Nothing of it is this worker's to report.
        assert Claimer(one_part(tmp_path), threading.Event(), clock=clock).run()["ok"] is True
        outcome, report = one_try(claimer)
        assert outcome == ingestnode._IDLE, report["errors"]
        assert watch.stats()["writer_pending_receipts"] == 0
        assert sequences(tmp_path) == wanted
    finally:
        engine.close()


def test_only_a_failed_pass_keeps_its_receipts_and_nothing_else():
    progress = writerwatch.Progress(60)
    fields = writerwatch._GAUGES + ("since", "oldest_pending")
    for field in fields:
        progress.set(field, 7)
    progress.released(unsettled=True)
    assert [progress.get(field) for field in fields if field != "pending_receipts"] \
        == [0] * (len(fields) - 1)
    assert progress.get("pending_receipts") == 7
    progress.settled()
    assert progress.get("pending_receipts") == 0
    for field in fields:
        progress.set(field, 7)
    progress.released()
    assert [progress.get(field) for field in fields] == [0] * len(fields)


def test_a_worker_that_is_replaced_starts_with_no_receipts():
    progress = writerwatch.Progress(60)
    progress.set("pending_receipts", 3)
    progress.released(unsettled=True)
    progress.reset()
    assert progress.get("pending_receipts") == 0
