"""Two deliverers on one journal never send the same alert.

At a hand-over of the worker lease two processes deliver for a while: the one that had
the lease has not noticed yet, or is still stopping, and the one that took it has
started. Each used to read the whole journal when it started, so an open digest, and a
queued alert, was in the memory of both and went out twice. Every row of the journal
has one holder now (`trailgrep.detect.held`): a deliverer sends what it has claimed,
and before it sends it asks the journal whether that is still its own.

Most tests run two deliverers of this process on one metadata store, each with its own
connection, as two processes have; two of them run two real processes.
"""

import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))

from journal_fixtures import (ALL, PEER, T0, WINDOW, Destination, accepted,  # noqa: E402,F401
                              alert, ended, ids, killed, restart, sink, started, until)

from trailgrep.detect import delivery  # noqa: E402
from trailgrep.store import Store  # noqa: E402

ROUNDS = 25
#: A digest window that is over while the claim of the deliverer that holds it is not.
SHORT = 5
#: Longer than any claim lasts without a sign of life.
QUIET = 600
JOIN_SECONDS = 60
#: How long a message is on its way where two deliverers send at the same moment: long
#: enough for the other one to look into the journal meanwhile.
ON_ITS_WAY = 0.002


def together(*calls):
    """Run the calls at the same moment, each on its own thread. Returns what each
    returned, and raises what one raised."""
    gate = threading.Barrier(len(calls))
    out = [None] * len(calls)
    wrong = []

    def run(index, call):
        try:
            gate.wait(JOIN_SECONDS)
            out[index] = call()
        except BaseException as err:  # noqa: BLE001 - shown by the test
            wrong.append(err)

    threads = [threading.Thread(target=run, args=pair) for pair in enumerate(calls)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(JOIN_SECONDS)
    assert not any(thread.is_alive() for thread in threads), "a deliverer did not return"
    if wrong:
        raise wrong[0]
    return out


def two(restart, sinks, folder=None, **options):
    """Two deliverers on one metadata store, on one clock, sending to one destination."""
    more = {"folder": folder} if folder is not None else {}
    first = restart(sinks, **dict(options, **more))
    second = restart(sinks, clock=first.clock, destination=first.destination,
                     **dict(options, **more))
    first.destination.pause = ON_ITS_WAY
    return first, second


class Waiting(Destination):
    """A destination that has a message for as long as the test says."""

    def __init__(self):
        super().__init__()
        self.arrived = threading.Event()
        self.answer = threading.Event()

    def __call__(self, request):
        self.arrived.set()
        assert self.answer.wait(JOIN_SECONDS), "nobody let the destination answer"
        return super().__call__(request)


def queued(restart, count, folder=None):
    """Alerts that were accepted and that no deliverer has taken up."""
    writer = restart([], **({"folder": folder} if folder is not None else {}))
    for number in range(count):
        assert writer.deliverer.submit(alert(number), None, "alert_%d" % number)
    return writer


def held(one, count=3):
    """Alerts that a deliverer holds for the digest of its destination."""
    for number in range(count):
        assert one.deliverer.submit(alert(number), None, "alert_%d" % number)
    assert [record["status"] for record in one.deliverer.drain()] == ["queued"] * count


# -- the reported shape: both deliver, and a digest goes out twice ---------------------


def test_a_deliverer_that_starts_leaves_an_open_digest_to_the_one_that_holds_it(tmp_path,
                                                                               restart):
    first, second = two(restart, [sink("one", digest_seconds=SHORT)])
    held(first)
    first.clock[0] += SHORT + 1         # the window is over, and both are at work
    assert second.deliverer.flush() == [] and first.destination.requests == [], \
        "the one that started sent a digest that the other holds"
    records = first.deliverer.flush()
    assert [record["status"] for record in records] == ["delivered"]
    assert ids(first.destination.requests) == [ALL]
    assert second.deliverer.flush(force=True) == [] and first.deliverer.flush(force=True) == []
    assert len(first.destination.requests) == 1 and first.waiting() == 0


def test_a_deliverer_that_gave_no_sign_of_life_does_not_send_the_digest_another_took(
        tmp_path, restart):
    first, second = two(restart, [sink("one", digest_seconds=SHORT)])
    held(first)
    first.clock[0] += QUIET             # ten minutes in which `first` did nothing
    records = second.deliverer.flush()
    assert [record["status"] for record in records] == ["delivered"]
    assert ids(first.destination.requests) == [ALL]
    # `first` comes back with the digest still in its memory. It is not its own any more.
    assert first.deliverer.flush() == [] and first.deliverer.flush(force=True) == []
    assert len(first.destination.requests) == 1 and first.waiting() == 0


def test_a_deliverer_that_gave_no_sign_of_life_does_not_send_the_alerts_another_took(
        tmp_path, restart):
    queued(restart, 3)
    first, second = two(restart, [sink("one")])
    assert len(first.deliverer.drain(limit=1)) == 1     # it took all three and sent one
    first.clock[0] += QUIET
    assert [record["status"] for record in second.deliverer.drain()] == ["delivered"] * 2
    assert first.deliverer.drain() == [], "it sent what another deliverer had taken over"
    assert sorted(first.destination.sent()) == ALL and first.waiting() == 0


def test_a_deliverer_that_comes_back_does_not_send_what_another_one_is_sending(tmp_path,
                                                                              restart):
    queued(restart, 2)
    first = restart([sink("one")])
    slow = Waiting()
    second = restart([sink("one")], clock=first.clock, destination=slow)
    assert len(first.deliverer.drain(limit=1)) == 1     # it took both and sent one
    first.clock[0] += QUIET                             # and then gave no sign of life
    sender = threading.Thread(target=second.deliverer.drain)
    sender.start()
    try:
        assert slow.arrived.wait(JOIN_SECONDS)          # the other one sends the second
        assert first.deliverer.drain() == [], "it sent an alert that another one is sending"
    finally:
        slow.answer.set()
        sender.join(JOIN_SECONDS)
    assert first.destination.sent() == ["det_0000"] and slow.sent() == ["det_0001"]
    assert first.waiting() == 0


def test_a_sign_of_life_keeps_a_digest_through_a_long_window(tmp_path, restart):
    first, second = two(restart, [sink("one", digest_seconds=QUIET)])
    held(first)
    for _step in range(QUIET // 20 + 1):
        # Both look around every twenty seconds, as two workers do.
        assert first.deliverer.flush() + second.deliverer.flush() == [] or \
            first.clock[0] >= T0 + 10 + QUIET
        first.clock[0] += 20
    assert ids(first.destination.requests) == [ALL], "the digest went out once, from its holder"
    assert second.deliverer.flush(force=True) == [] and len(first.destination.requests) == 1


# -- two that ask at the same moment ---------------------------------------------------


def test_two_deliverers_that_drain_one_journal_send_each_alert_once(tmp_path, restart):
    wanted = ["det_%04d" % number for number in range(8)]
    shared = 0
    for number in range(ROUNDS):
        folder = tmp_path / ("round_%d" % number)
        folder.mkdir()
        queued(restart, 8, folder)
        # A queue of three: each takes a few at a time, so both get some.
        first, second = two(restart, [sink("one")], folder, max_queue=3)
        mine, yours = together(first.deliverer.drain, second.deliverer.drain)
        assert sorted(first.destination.sent()) == wanted, "round %d" % number
        assert first.waiting() == 0
        shared += bool(mine and yours)
    assert shared, "the two never worked at the same time: the test proved nothing"


def test_two_deliverers_that_flush_one_digest_send_it_once(tmp_path, restart):
    for number in range(ROUNDS):
        folder = tmp_path / ("round_%d" % number)
        folder.mkdir()
        writer = restart([sink("one", digest_seconds=WINDOW)], folder=folder)
        held(writer)
        writer.deliverer.stop(timeout=0)            # it stops with the window open
        first, second = two(restart, [sink("one", digest_seconds=WINDOW)], folder)
        first.clock[0] += WINDOW + 1
        together(first.deliverer.flush, second.deliverer.flush)
        assert ids(first.destination.requests) == [ALL], "round %d" % number
        assert first.waiting() == 0


def test_a_digest_that_was_being_sent_at_a_kill_is_sent_again_by_one_of_two(tmp_path, restart):
    for number in range(4):
        folder = tmp_path / ("round_%d" % number)
        folder.mkdir()
        killed(folder, "sending")
        assert accepted(folder) == []
        first, second = two(restart, [sink("one", digest_seconds=WINDOW)], folder)
        together(first.deliverer.flush, second.deliverer.flush)
        assert ids(first.destination.requests) == [ALL], "round %d" % number
        assert first.waiting() == 0


def racing(folder, scenario):
    """Two real processes that send what the journal of a folder holds, from the same
    moment on. Returns what each sent."""
    racers = []
    try:
        for name in ("a", "b"):
            racers.append(started(folder, scenario, name, child=PEER, ready="ready-" + name))
        (folder / "go").write_text("go\n")
        until(lambda: len(accepted(folder, "sent-a.jsonl"))
              + len(accepted(folder, "sent-b.jsonl")) >= 1 and _settled(folder),
              what="the two processes sent nothing")
        (folder / "done").write_text("done\n")
        for racer in racers:
            racer.wait(JOIN_SECONDS)
        assert [racer.returncode for racer in racers] == [0, 0]
    finally:
        for racer in racers:
            ended(racer)
    return ids(accepted(folder, "sent-a.jsonl")), ids(accepted(folder, "sent-b.jsonl"))


def _settled(folder):
    """Nothing waits in the journal of a folder any more."""
    store = Store(os.path.join(str(folder), "meta.db"))
    try:
        with store.transaction() as conn:
            return conn.execute("SELECT COUNT(*) FROM detect_held").fetchone()[0] == 0
    finally:
        store.close()


def test_two_processes_on_one_journal_send_each_alert_once(tmp_path, restart):
    for number in range(3):
        folder = tmp_path / ("round_%d" % number)
        folder.mkdir()
        queued(restart, 12, folder)
        mine, yours = racing(folder, "racer")
        sent = sorted(one for message in mine + yours for one in message)
        assert sent == ["det_%04d" % number for number in range(12)], "round %d" % number


def test_two_processes_on_one_journal_send_an_open_digest_once(tmp_path, restart):
    for number in range(3):
        folder = tmp_path / ("round_%d" % number)
        folder.mkdir()
        writer = restart([sink("one", digest_seconds=WINDOW)], folder=folder)
        held(writer)
        writer.deliverer.stop(timeout=0)
        mine, yours = racing(folder, "racer-digest")
        assert mine + yours == [ALL], "round %d" % number


# -- giving back, and a worker that is already running ---------------------------------


def test_a_stop_gives_an_open_digest_to_the_other_deliverer_at_once(tmp_path, restart):
    first, second = two(restart, [sink("one", digest_seconds=SHORT)])
    held(first)
    assert second.deliverer.flush() == []
    first.deliverer.stop(timeout=0)     # it had no time to send: the digest is given back
    assert first.deliverer.waiting == 3
    first.clock[0] += SHORT + 1         # far less than a claim lasts
    records = second.deliverer.flush()
    assert [record["status"] for record in records] == ["delivered"]
    assert ids(first.destination.requests) == [ALL] and first.waiting() == 0
    assert first.deliverer.flush(force=True) == [] and len(first.destination.requests) == 1


def test_a_running_worker_leaves_what_another_deliverer_holds(tmp_path, restart, monkeypatch):
    monkeypatch.setattr(delivery, "FLUSH_SECONDS", 0.05)
    monkeypatch.setattr(delivery, "LOOK_SECONDS", 0.05, raising=False)
    first, second = two(restart, [sink("one", digest_seconds=SHORT)])
    held(first)
    flushes = []
    flush = second.deliverer.flush
    second.deliverer.flush = lambda *args, **kwargs: (flushes.append(1), flush(*args, **kwargs))[1]
    second.deliverer.start()            # the process that took the lease
    first.clock[0] += SHORT + 1
    seen = len(flushes)
    until(lambda: len(flushes) >= seen + 3, what="the worker did not flush")
    assert first.destination.requests == [], "the worker sent a digest another one holds"
    assert [record["status"] for record in first.deliverer.flush()] == ["delivered"]
    seen = len(flushes)
    until(lambda: len(flushes) >= seen + 3, what="the worker did not flush")
    second.deliverer.stop()
    assert ids(first.destination.requests) == [ALL] and first.waiting() == 0


def test_a_worker_takes_up_what_a_stop_gave_back_without_being_started_again(
        tmp_path, restart, monkeypatch):
    monkeypatch.setattr(delivery, "FLUSH_SECONDS", 0.05)
    monkeypatch.setattr(delivery, "LOOK_SECONDS", 0.05, raising=False)
    first, second = two(restart, [sink("one", digest_seconds=SHORT)])
    held(first)
    second.deliverer.start()            # it runs before `first` has stopped
    first.deliverer.stop(timeout=0)
    first.clock[0] += SHORT + 1
    until(lambda: first.destination.requests, what="nobody sent the digest")
    second.deliverer.stop()
    assert ids(first.destination.requests) == [ALL] and first.waiting() == 0
    assert first.deliverer.flush(force=True) == [] and len(first.destination.requests) == 1


# -- the journal itself ----------------------------------------------------------------


def test_every_row_is_claimed_by_one_of_many_that_ask_at_once(tmp_path):
    from trailgrep.detect.held import Claimant, Journal
    store = Store(str(tmp_path / "meta.db"))
    try:
        journal = Journal(store, clock=lambda: T0)
        wanted = [journal.hold("queued", "", T0, {"detection": alert(number)})
                  for number in range(200)]

        owners = [Claimant() for _number in range(8)]   # they outlive their threads

        def taker(me):
            mine = []
            while True:
                rows = journal.claim(me, limit=7)
                if not rows:
                    return mine
                mine.extend(row["seq"] for row in rows)
                time.sleep(ON_ITS_WAY)              # the others get their turn

        taken = together(*[lambda me=me: taker(me) for me in owners])
        assert sorted(seq for one in taken for seq in one) == wanted
        assert sum(1 for one in taken if one) > 1
        assert all(row["owner"] and row["claims"] == 1 for row in journal.rows())
    finally:
        store.close()


def test_a_claim_ends_when_it_is_given_back_when_it_is_old_and_when_its_holder_is_gone(
        tmp_path):
    from trailgrep.detect.held import Claimant, Journal
    store = Store(str(tmp_path / "meta.db"))
    try:
        clock = [T0]
        journal = Journal(store, clock=lambda: clock[0])
        one, other = Claimant(60), Claimant(60)
        seq = journal.hold("queued", "", T0, {"detection": alert(0)})
        assert [row["seq"] for row in journal.claim(one)] == [seq]
        assert journal.claim(other) == []
        assert journal.owns(one, seq) and not journal.owns(other, seq)
        clock[0] += 59                              # within the time, and it was just seen
        assert journal.claim(other) == []
        clock[0] += 61                              # no sign of life for too long
        again = journal.claim(other)
        assert [(row["seq"], row["again"]) for row in again] == [(seq, True)]
        assert not journal.owns(one, seq) and journal.owns(other, seq)
        assert journal.release(other) == 1          # given back
        assert [row["seq"] for row in journal.claim(one)] == [seq]
        name = one.name
        del one                                     # its deliverer is no more
        assert [row["owner"] for row in journal.rows()] == [name]
        assert [row["seq"] for row in journal.claim(other)] == [seq]
        assert [found["owner"] for found in journal.claimants()] == [other.name]
    finally:
        store.close()


def test_a_journal_of_the_first_form_is_taken_up(tmp_path):
    from trailgrep.detect.held import Claimant, Journal
    store = Store(str(tmp_path / "meta.db"))
    try:
        with store.transaction() as conn:           # the table as it was first made
            conn.execute(
                "CREATE TABLE detect_held (seq INTEGER PRIMARY KEY AUTOINCREMENT, "
                "kind TEXT NOT NULL, sink_id TEXT NOT NULL, opened_at REAL NOT NULL, "
                "batch TEXT, body TEXT NOT NULL, at REAL NOT NULL)")
            conn.execute("INSERT INTO detect_held (kind, sink_id, opened_at, batch, body, at) "
                         "VALUES ('digest', 'snk_one', ?, NULL, '{\"detection_id\": \"d\"}', ?)",
                         (T0, T0))
        journal = Journal(store)
        assert [(row["owner"], row["claims"]) for row in journal.rows()] == [(None, 0)]
        me = Claimant()
        assert [row["body"] for row in journal.claim(me)] == [{"detection_id": "d"}]
        assert journal.take("digest", "snk_one", me)[1:] == ([{"detection_id": "d"}], 1)
    finally:
        store.close()
