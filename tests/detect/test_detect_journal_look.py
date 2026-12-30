"""An alert is sent by the process that delivers, whichever process accepted it.

Several processes can share a metadata store. One of them holds the worker lease and
runs the delivery worker; the others accept alerts as well (a system alert, a backtest
that is asked to notify) and deliver nothing. What such a process accepted used to stay
in its own memory and in the journal until some process started a deliverer again: the
worker read the journal once, when it started.

The journal is the queue now (`trailgrep.detect.held`): accepting an alert writes a
row, and the worker looks for rows that nobody holds whenever it has nothing in hand,
at least every `TRAILGREP_DETECT_DELIVERY_LOOK_SECONDS`. Half of the tests run two real
processes on one metadata store; neither is started a second time.
"""

import os
import subprocess
import sys
import time
from contextlib import contextmanager

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from journal_fixtures import (ALL, PEER, SRC, accepted, alert, ended,  # noqa: E402,F401
                              finished, ids, restart, sink, started, until)

from trailgrep.detect import delivery  # noqa: E402

LOOK = "TRAILGREP_DETECT_DELIVERY_LOOK_SECONDS"
CLAIM = "TRAILGREP_DETECT_DELIVERY_CLAIM_SECONDS"
#: A look period for the tests that are not about the one the program ships with.
SOON = {LOOK: "0.2"}
JOIN_SECONDS = 60
#: How long a worker of this process gets for something it should do at once.
SHORT_WAIT = 10.0


@contextmanager
def delivering(folder, scenario="holder", numbers=(), **environment):
    """A second process that runs the delivery worker, as the one with the worker lease
    does. It is started once."""
    process = started(folder, scenario, "h", *[str(number) for number in numbers],
                      child=PEER, ready="ready-h", **environment)
    try:
        yield process
    finally:
        ended(process)


def stop(folder, process):
    """Tell the process that delivers to stop, and wait until it has ended by itself."""
    (folder / "stop-h").write_text("stop\n")
    process.wait(JOIN_SECONDS)
    assert process.returncode == 0, process.stdout.read().decode("utf-8", "replace")


def sent(folder):
    """What the destination has from the process that delivers, message by message."""
    return ids(accepted(folder, "sent-h.jsonl"))


def accept(one, numbers):
    for number in numbers:
        assert one.deliverer.submit(alert(number), None, "alert_%d" % number)


def named(numbers):
    return ["det_%04d" % number for number in numbers]


# -- two processes: one accepts, the other delivers ------------------------------------


def test_an_alert_accepted_by_a_process_that_does_not_deliver_is_sent_by_the_one_that_does(
        tmp_path, restart):
    with delivering(tmp_path) as process:           # with the look period it ships with
        here = restart([sink("one")], real=True)    # no worker: this process has no lease
        accept(here, range(3))
        until(lambda: len(sent(tmp_path)) == 3,
              what="the process that delivers did not send what the other one accepted")
        assert process.poll() is None, "the process that delivers must not have ended"
        until(lambda: here.statuses() == ["delivered"] * 3 and here.waiting() == 0,
              what="the deliveries were not recorded")
        assert here.destination.requests == [], "the process without a worker sent"
        stop(tmp_path, process)
    assert sent(tmp_path) == [[one] for one in ALL]


def test_what_a_process_accepted_before_it_ended_is_sent_without_a_restart(
        tmp_path, restart, monkeypatch):
    monkeypatch.setattr(delivery, "LOOK_SECONDS", 0.1, raising=False)
    here = restart([sink("one")], real=True)
    here.deliverer.start()                          # this process has the lease
    worker = here.deliverer._thread
    assert "accepted 3" in finished(tmp_path, "acceptor", "a", "0", "1", "2")
    until(lambda: len(here.destination.requests) == 3,
          what="the worker did not send what the other process accepted")
    assert here.deliverer._thread is worker and here.deliverer.running
    here.deliverer.stop()
    assert here.destination.sent() == ALL
    assert here.waiting() == 0 and here.statuses() == ["delivered"] * 3


def test_the_process_that_delivers_sends_its_own_alerts_and_the_other_ones(tmp_path, restart):
    with delivering(tmp_path, "holder", [0, 1], **SOON) as process:
        here = restart([sink("one")], real=True)
        accept(here, [2, 3, 4])
        until(lambda: len(sent(tmp_path)) == 5, what="not every alert was sent")
        stop(tmp_path, process)
    assert sorted(one for message in sent(tmp_path) for one in message) == named(range(5))
    assert here.waiting() == 0 and here.destination.requests == []


def test_alerts_accepted_elsewhere_join_the_open_digest_of_the_process_that_delivers(
        tmp_path, restart):
    with delivering(tmp_path, "holder-digest", [0], **SOON) as process:
        here = restart([sink("one", digest_seconds=3600)], real=True)
        until(lambda: here.waiting("digest") == 1,
              what="the process that delivers did not hold its own alert for the digest")
        accept(here, [1, 2])
        until(lambda: here.waiting("digest") == 3 and here.waiting("queued") == 0,
              what="what the other process accepted did not join the open digest")
        assert sent(tmp_path) == []                 # the window is open
        stop(tmp_path, process)                     # a stop sends the open digest
    assert sent(tmp_path) == [ALL] and here.waiting() == 0


def test_alerts_accepted_by_two_other_processes_are_sent_in_the_order_they_were_accepted(
        tmp_path, restart):
    finished(tmp_path, "acceptor", "a", "0", "1")
    here = restart([sink("one")])
    accept(here, [2])
    finished(tmp_path, "acceptor", "b", "3")
    assert here.deliverer.pending == 4              # whoever accepted them
    assert [record["status"] for record in here.deliverer.drain()] == ["delivered"] * 4
    assert here.destination.sent() == named(range(4)) and here.deliverer.pending == 0


# -- two deliverers of one store, in this process --------------------------------------


def both(restart, sinks, **options):
    """A deliverer that accepts and one that delivers, on one store and one clock."""
    acceptor = restart(sinks, **options)
    worker = restart(sinks, clock=acceptor.clock, destination=acceptor.destination)
    return acceptor, worker


def test_a_worker_takes_up_what_another_deliverer_accepts_again_and_again(
        tmp_path, restart, monkeypatch):
    monkeypatch.setattr(delivery, "LOOK_SECONDS", 0.05, raising=False)
    acceptor, worker = both(restart, [sink("one")])
    worker.deliverer.start()
    for turn in range(3):                           # with the worker idle in between
        accept(acceptor, range(3 * turn, 3 * turn + 3))
        until(lambda: len(acceptor.destination.requests) == 3 * turn + 3, SHORT_WAIT,
              what="the worker did not take up what was accepted in turn %d" % turn)
    worker.deliverer.stop()
    assert sorted(acceptor.destination.sent()) == named(range(9)) and acceptor.waiting() == 0


def test_a_worker_that_was_stopped_and_started_again_goes_on_looking(
        tmp_path, restart, monkeypatch):
    monkeypatch.setattr(delivery, "LOOK_SECONDS", 0.05, raising=False)
    acceptor, worker = both(restart, [sink("one")])
    worker.deliverer.start()
    worker.deliverer.stop()
    accept(acceptor, range(3))                      # while nobody delivers
    worker.deliverer.start()
    accept(acceptor, [3])
    until(lambda: len(acceptor.destination.requests) == 4, SHORT_WAIT,
          what="the worker that was started again did not send what waited")
    worker.deliverer.stop()
    assert acceptor.destination.sent() == named(range(4)) and acceptor.waiting() == 0


def test_a_process_that_accepted_and_delivers_later_sends_nothing_twice(
        tmp_path, restart, monkeypatch):
    monkeypatch.setattr(delivery, "LOOK_SECONDS", 0.05, raising=False)
    first, second = both(restart, [sink("one")])
    assert first.deliverer.drain() == []            # it has looked: nothing waits
    accept(first, range(3))
    assert len(second.deliverer.drain()) == 3       # the one that delivers sends them
    assert first.deliverer.drain() == [], "what it accepted was still in its memory"
    first.deliverer.start()                         # it is given the lease
    time.sleep(0.3)
    first.deliverer.stop()
    assert first.destination.sent() == ALL and first.waiting() == 0


def test_a_process_that_only_accepts_does_not_fill_up(tmp_path, restart):
    acceptor, worker = both(restart, [sink("one")], max_queue=2)
    for turn in range(5):
        accept(acceptor, [2 * turn, 2 * turn + 1])  # as many as its queue has room for
        assert len(worker.deliverer.drain()) == 2
    assert acceptor.destination.sent() == named(range(10))
    assert acceptor.deliverer.dropped == 0 and acceptor.statuses() == ["delivered"] * 10


def test_the_bound_of_the_queue_counts_what_another_process_accepted(tmp_path, restart):
    finished(tmp_path, "acceptor", "a", "0", "1")   # two wait already
    here = restart([sink("one")], max_queue=2)
    assert here.deliverer.submit(alert(2), None, "alert_2") is False
    assert here.deliverer.dropped == 1 and here.waiting("queued") == 2
    assert [(record["status"], record["reason"], record["detection_id"])
            for record in here.detections.list_deliveries()] == [
                ("failed", "queue_full", "det_0002")]
    assert len(here.deliverer.drain()) == 2         # there is room again
    assert here.deliverer.submit(alert(2), None, "alert_2") is True


def test_an_alert_this_process_accepts_does_not_wait_for_the_look_period(
        tmp_path, restart, monkeypatch):
    monkeypatch.setattr(delivery, "LOOK_SECONDS", 60.0, raising=False)
    here = restart([sink("one")])
    here.deliverer.start()
    time.sleep(0.3)                                 # the worker has looked, and waits
    for number in range(3):
        accept(here, [number])
        until(lambda: len(here.destination.requests) == number + 1, SHORT_WAIT,
              what="an alert of this process waited for the look period")
    here.deliverer.stop()
    assert here.destination.sent() == ALL and here.waiting() == 0


# -- the two settings ------------------------------------------------------------------

PRINT = ("from trailgrep.detect import delivery; "
         "print(delivery.LOOK_SECONDS, delivery.CLAIM_SECONDS)")


@pytest.mark.parametrize("look, claim, expected", [
    (None, None, [2.0, 60.0]),              # the defaults
    ("0.5", "120", [0.5, 120.0]),
    ("0.01", "1", [0.2, 15.0]),             # below the range: the least
    ("900", "99999", [60.0, 3600.0]),       # above it: the most
    ("soon", "", [2.0, 60.0]),              # no number: the default
    ("nan", "inf", [2.0, 3600.0]),
    (" 5 ", "-3", [5.0, 15.0]),
])
def test_the_look_period_and_the_claim_time_are_read_from_the_environment(look, claim,
                                                                          expected):
    env = dict(os.environ, PYTHONPATH=SRC, PYTHONDONTWRITEBYTECODE="1")
    for name, value in ((LOOK, look), (CLAIM, claim)):
        env.pop(name, None)
        if value is not None:
            env[name] = value
    done = subprocess.run([sys.executable, "-B", "-c", PRINT], env=env, timeout=JOIN_SECONDS,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert done.returncode == 0, done.stdout.decode("utf-8", "replace")
    assert [float(number) for number in done.stdout.split()] == expected


def test_a_deliverer_works_with_the_settings_unless_it_is_told_otherwise(tmp_path, restart,
                                                                         monkeypatch):
    assert (delivery.LOOK_VARIABLE, delivery.CLAIM_VARIABLE) == (LOOK, CLAIM)
    monkeypatch.setattr(delivery, "LOOK_SECONDS", 7.0)
    monkeypatch.setattr(delivery, "CLAIM_SECONDS", 90.0)
    plain = restart([sink("one")]).deliverer
    assert (plain.look_seconds, plain.claim_seconds, plain.claimant.period) == (7.0, 90.0, 90.0)
    told = restart([sink("one")], look_seconds=1, claim_seconds=30).deliverer
    assert (told.look_seconds, told.claim_seconds, told.claimant.period) == (1.0, 30.0, 30.0)
