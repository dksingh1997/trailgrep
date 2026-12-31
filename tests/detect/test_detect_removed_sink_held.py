"""A sink that is removed while alerts are held for it: every one of them is recorded.

"Alerts that waited for a sink that was deleted in the meantime are not sent. Each gets
a delivery record with the status `failed` and the reason `unknown_sink`"
(docs/site/detections/sinks.md, "After a restart"). That was so for the alerts in the
open digest of the sink. The alerts its rate limit had held back for a summary were
taken out of memory and out of the journal without a word: their last record said
`rate_limited`, a summary follows, for a sink that no longer existed. And for both
kinds the rows of the journal were removed first and the records written after, one by
one: a store that could not take a record, or a kill between the two, left alerts that
were neither held nor recorded.

What holds now. An alert a rate limit held back gets its `unknown_sink` record like an
alert in a digest, also when the summary was being sent when its process was killed.
With the server's store the records and the end of the held rows are one transaction,
and a deliverer records the rows it holds itself.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import T0  # noqa: E402
from journal_fixtures import WINDOW, alert, restart, sink  # noqa: E402,F401

from trailgrep.detect import DetectionStore, Deliverer  # noqa: E402
from trailgrep.sinks import DeliveryState, Response  # noqa: E402

DIGEST_GONE = "The sink was removed before the digest with this alert was sent."
SUMMARY_GONE = "The sink was removed before the summary that names this alert was sent."


def _failed(store):
    return sorted((record["alert_id"], record["reason"], record["error"])
                  for record in store.list_deliveries() if record["status"] == "failed")


def _memory(sinks, clock):
    """A deliverer without a journal, and what it sent."""
    sent, lines = [], []

    def transport(request):
        sent.append(request.url)
        return Response(200, {}, b"ok")

    store = DetectionStore()
    deliverer = Deliverer(store, sinks, transport=transport, sleep=lambda seconds: None,
                          now=lambda: clock["now"], state=DeliveryState(), log=lines.append)
    return store, deliverer, sent, lines


def _held_back(deliverer, count):
    for number in range(count):
        deliverer.submit(alert(number), None, "alert_%d" % number)
    statuses = [record["status"] for record in deliverer.drain()]
    assert statuses == ["delivered"] + ["rate_limited"] * (count - 1)


def test_alerts_a_rate_limit_held_back_for_a_removed_sink_get_a_failed_record():
    sinks, clock = [sink("chat", rate_limit_per_minute=1)], {"now": T0}
    store, deliverer, sent, _lines = _memory(sinks, clock)
    _held_back(deliverer, 3)
    del sinks[:]                                     # the sink is removed
    clock["now"] += 61
    assert deliverer.flush() == [] and len(sent) == 1        # no summary can be sent
    assert _failed(store) == [("alert_1", "unknown_sink", SUMMARY_GONE),
                              ("alert_2", "unknown_sink", SUMMARY_GONE)]
    for record in store.list_deliveries()[-2:]:
        assert (record["sink_id"], record["rule_id"], record["attempts"]) == \
            ("snk_chat", "rule-one", [])
    assert deliverer.state.rates == {}               # nothing is held for it any more
    assert deliverer.flush(force=True) == [] and len(store.list_deliveries()) == 5


def test_alerts_a_summary_does_not_remember_by_name_are_said_in_the_log(monkeypatch):
    monkeypatch.setattr("trailgrep.sinks.delivery.MAX_HELD", 2)
    sinks, clock = [sink("chat", rate_limit_per_minute=1)], {"now": T0}
    store, deliverer, _sent, lines = _memory(sinks, clock)
    _held_back(deliverer, 5)
    del sinks[:]
    deliverer.flush()
    assert [entry[0] for entry in _failed(store)] == ["alert_1", "alert_2"]
    assert any("2 alert(s) that the rate limit of the removed sink snk_chat held back "
               "have no delivery record" in line for line in lines), lines


def test_a_digest_and_a_rate_limit_of_one_removed_sink_are_both_recorded():
    sinks, clock = [sink("mail", digest_seconds=WINDOW, digest_bypass_severity="high",
                         rate_limit_per_minute=1)], {"now": T0}
    store, deliverer, sent, _lines = _memory(sinks, clock)
    for number in range(2):                          # held for the digest
        deliverer.submit(alert(number), None, "alert_%d" % number)
    for number in range(2, 5):                       # past the digest: one goes out
        deliverer.submit(alert(number, severity="high"), None, "alert_%d" % number)
    assert [record["status"] for record in deliverer.drain()] == [
        "queued", "queued", "delivered", "rate_limited", "rate_limited"]
    del sinks[:]
    deliverer.flush()
    assert len(sent) == 1
    assert _failed(store) == [
        ("alert_0", "unknown_sink", DIGEST_GONE), ("alert_1", "unknown_sink", DIGEST_GONE),
        ("alert_3", "unknown_sink", SUMMARY_GONE), ("alert_4", "unknown_sink", SUMMARY_GONE)]


# ------------------------------------------------------------ with the server's store


def test_with_a_journal_every_alert_a_rate_limit_held_back_is_recorded(restart,
                                                                      monkeypatch):
    monkeypatch.setattr("trailgrep.sinks.delivery.MAX_HELD", 2)
    sinks = [sink("chat", rate_limit_per_minute=1)]
    one = restart(sinks)
    _held_back(one.deliverer, 5)
    assert one.waiting("summary") == 4               # memory names two of them
    del sinks[:]
    one.clock[0] += 61
    assert one.deliverer.flush() == [] and len(one.destination.requests) == 1
    assert _failed(one.detections) == [
        ("alert_%d" % number, "unknown_sink", SUMMARY_GONE) for number in (1, 2, 3, 4)]
    assert one.waiting() == 0
    assert one.deliverer.flush(force=True) == []
    assert len(one.detections.list_deliveries()) == 5 + 4


def test_with_a_journal_the_next_process_records_what_a_removed_sink_held_back(restart):
    sinks = [sink("chat", rate_limit_per_minute=1)]
    first = restart(sinks)
    _held_back(first.deliverer, 3)
    first.deliverer.stop(timeout=0)                  # the sink is removed while none runs
    second = restart([sink("another")], clock=first.clock)
    second.deliverer.flush()
    assert second.destination.requests == []
    assert _failed(second.detections) == [("alert_1", "unknown_sink", SUMMARY_GONE),
                                          ("alert_2", "unknown_sink", SUMMARY_GONE)]
    assert second.waiting() == 0


@pytest.mark.parametrize("options, gone", [
    ({"rate_limit_per_minute": 1}, SUMMARY_GONE),
    ({"digest_seconds": WINDOW}, DIGEST_GONE),
])
def test_with_a_journal_a_message_that_was_being_sent_for_a_removed_sink_is_recorded(
        restart, options, gone):
    """The summary (the digest) was on its way when its process was gone. The next one
    would send it again as it was; the sink is no longer there."""
    sinks = [sink("chat", **options)]
    first = restart(sinks)
    for number in range(3):
        first.deliverer.submit(alert(number), None, "alert_%d" % number)
    first.deliverer.drain()
    held = first.waiting()
    assert held == (2 if "rate_limit_per_minute" in options else 3)
    first.clock[0] += WINDOW + 1

    def gone_here(request):
        raise KeyboardInterrupt()                    # the process ends in this send

    first.deliverer.transport = gone_here
    with pytest.raises(KeyboardInterrupt):
        first.deliverer.flush()
    rows = first.deliverer.journal.rows()
    assert len(rows) == held and all(row["batch"] for row in rows)    # they were being sent
    first.deliverer.stop(timeout=0)

    second = restart([], clock=first.clock)
    second.deliverer.flush()
    assert second.destination.requests == []
    assert _failed(second.detections) == [
        ("alert_%d" % number, "unknown_sink", gone) for number in range(3 - held, 3)]
    assert second.waiting() == 0


@pytest.mark.parametrize("options, kind, gone", [
    ({"rate_limit_per_minute": 1}, "summary", SUMMARY_GONE),
    ({"digest_seconds": WINDOW}, "digest", DIGEST_GONE),
])
def test_with_a_journal_the_records_and_the_end_of_the_rows_are_one_step(
        restart, options, kind, gone):
    sinks = [sink("chat", **options)]
    one = restart(sinks)
    lines = []
    one.deliverer.log = lines.append
    for number in range(4):
        one.deliverer.submit(alert(number), None, "alert_%d" % number)
    one.deliverer.drain()
    held = one.waiting(kind)
    assert held == (3 if kind == "summary" else 4)
    del sinks[:]
    write, taken = one.detections.record_delivery, []

    def full(record):
        # The store takes the record of one alert, and no more.
        taken.append(record["alert_id"])
        if len(taken) == 2:
            raise OSError("No space left on device")
        return write(record)

    one.detections.record_delivery = full
    one.deliverer.flush()
    one.detections.record_delivery = write
    # Not one record is kept, and the alerts are still held: nothing is half done.
    assert _failed(one.detections) == [] and one.waiting(kind) == held
    assert any("could not be recorded, and stay held" in line for line in lines), lines

    one.deliverer.flush()                            # the store takes them now
    assert _failed(one.detections) == [
        ("alert_%d" % number, "unknown_sink", gone) for number in range(4 - held, 4)]
    assert one.waiting() == 0
    one.deliverer.flush()
    assert len(_failed(one.detections)) == held      # and once


def test_with_a_journal_a_deliverer_records_the_rows_it_holds_and_no_others(restart):
    """Two deliverers on one store, as at a hand-over. The alerts are held by the first.
    The second has nothing of that sink and records nothing; the first records each
    alert once."""
    sinks = [sink("chat", rate_limit_per_minute=1)]
    holder = restart(sinks)
    _held_back(holder.deliverer, 3)
    other = restart(sinks, clock=holder.clock)
    del sinks[:]
    other.deliverer.flush()
    assert _failed(other.detections) == [] and holder.waiting("summary") == 2
    holder.deliverer.flush()
    assert _failed(holder.detections) == [("alert_1", "unknown_sink", SUMMARY_GONE),
                                          ("alert_2", "unknown_sink", SUMMARY_GONE)]
    assert holder.waiting() == 0
    other.deliverer.flush()
    assert len(_failed(other.detections)) == 2
