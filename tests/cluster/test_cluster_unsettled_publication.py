"""One worker's stalled publication on a node whose other workers commit.

The node's gauge of pending receipts is a sum over its workers, and its commit time
is the newest of any of them. `TrailgrepPublicationStalled` asked for "receipts
pending and no commit": on a node with several workers, one that commits kept the
alert off for another whose publication no try could settle. The node therefore
says, for the worker that is worst off, how long it has had a publication pending
without a commit of its own.
"""

import yaml
from pathlib import Path

from trailgrep.cluster import node_samples, writerwatch

RULES = Path(__file__).resolve().parents[2] / "deploy" / "monitoring" / "trailgrep.rules.yml"
NAME = "writer_unsettled_publication_seconds"


class Wall(object):
    """The wall clock of the module under test."""

    def __init__(self, monkeypatch, now=1000000.0):
        self.now = now
        monkeypatch.setattr(writerwatch.time, "time", lambda: self.now)


def commit(worker):
    worker.batch(writerwatch.time.monotonic(), 5)


def test_a_worker_that_commits_does_not_hide_one_whose_publication_is_stuck(monkeypatch):
    wall = Wall(monkeypatch)
    watch = writerwatch.Watch(2, 60)
    stuck, busy = watch.workers
    stuck.set("pending_receipts", 1)
    for _ in range(40):
        wall.now += 10
        commit(busy)
        stuck.released(unsettled=True)          # a try that failed, and the next one
        stuck.set("pending_receipts", 1)
    stats = watch.stats()
    # What the old rule read: receipts pending, and a commit a moment ago.
    assert stats["writer_pending_receipts"] == 1
    assert stats["writer_last_commit_timestamp_seconds"] == wall.now
    # What it could not see.
    assert stats[NAME] == 400


def test_a_worker_that_keeps_committing_is_never_long_without_a_commit(monkeypatch):
    wall = Wall(monkeypatch)
    watch = writerwatch.Watch(2, 60)
    worker = watch.workers[0]
    worker.set("pending_receipts", 1)           # the segment in flight, at every checkpoint
    for _ in range(100):
        wall.now += 30
        commit(worker)
        worker.set("pending_receipts", 1)
    wall.now += 7
    assert watch.stats()[NAME] == 7


def test_the_age_starts_when_the_receipt_is_pending_and_not_at_an_old_commit(monkeypatch):
    wall = Wall(monkeypatch)
    watch = writerwatch.Watch(1, 60)
    worker = watch.workers[0]
    commit(worker)
    wall.now += 3600                            # idle for an hour
    assert watch.stats()[NAME] == 0
    worker.set("pending_receipts", 2)           # takes a part another holder left unsettled
    wall.now += 20
    worker.set("pending_receipts", 1)           # one settled: the clock is the first one's
    wall.now += 5
    assert watch.stats()[NAME] == 25


def test_it_is_zero_again_when_the_publication_is_settled_or_in_other_hands(monkeypatch):
    wall = Wall(monkeypatch)
    for end in ("released", "settled", "reset", "set"):
        watch = writerwatch.Watch(1, 60)
        worker = watch.workers[0]
        worker.set("pending_receipts", 1)
        wall.now += 500
        worker.released(unsettled=True)
        assert watch.stats()[NAME] == 500, end
        if end == "set":
            worker.set("pending_receipts", 0)
        else:
            getattr(worker, end)()
            if end == "reset":
                worker.touch()
        assert watch.stats()[NAME] == 0, end
        worker.set("pending_receipts", 1)       # and the next one starts at its own time
        wall.now += 4
        assert watch.stats()[NAME] == 4, end


def test_a_worker_that_is_gone_is_not_counted(monkeypatch):
    wall = Wall(monkeypatch)
    watch = writerwatch.Watch(2, 60)
    gone = watch.workers[0]
    gone.set("pending_receipts", 1)
    wall.now += 900
    assert watch.stats()[NAME] == 900
    gone.set("alive", 0)
    stats = watch.stats()
    assert stats[NAME] == 0 and stats["writer_pending_receipts"] == 0


def test_the_node_exports_it_and_the_alert_reads_it():
    assert NAME in node_samples._WRITER
    watch = writerwatch.Watch(1, 60)
    names = [sample.name for sample in node_samples.application("writer", watch.stats())]
    assert "trailgrep_" + NAME in names
    rules = {rule["alert"]: rule
             for rule in yaml.safe_load(RULES.read_text())["groups"][0]["rules"]}
    stalled = " ".join(rules["TrailgrepPublicationStalled"]["expr"].split())
    assert "or (trailgrep_%s > 300)" % NAME in stalled
    # The first half is the rule as it was, for a node with one worker.
    assert ("( (trailgrep_writer_pending_receipts > 0) and "
            "(changes(trailgrep_writer_last_commit_timestamp_seconds[5m]) == 0) )") in stalled
    assert rules["TrailgrepPublicationStalled"]["for"] == "5m"
