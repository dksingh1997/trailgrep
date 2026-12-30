"""A resolve that waits for a worker is a row of its own kind in the delivery journal.

It was a queued alert with a mark in it (`action: resolve`). A server that does not know
the mark, one of the version before on the same data directory while an upgrade goes
on, takes every queued row for an alert that was opened and sends it as one: the
destination is told of the alert a second time, where it was to be told that the alert
is closed. A row of a kind such a server does not know is not an alert to it.

The kinds are written here as the journal stores them (`queued`, `resolve`), because
that is what another version reads.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from journal_fixtures import T0, alert, restart, sink  # noqa: E402,F401

from trailgrep.detect.held import Claimant, Full, Journal  # noqa: E402
from trailgrep.store import Store  # noqa: E402


def events(one):
    """What the destination was told, message after message."""
    return [(request["headers"].get("X-Trailgrep-Event"), request["body"]["detection_id"])
            for request in one.destination.requests]


def kinds(one):
    return [row["kind"] for row in one.deliverer.journal.rows()]


@pytest.fixture
def journal(tmp_path):
    store = Store(os.path.join(str(tmp_path), "meta.db"))
    yield Journal(store, lambda: T0)
    store.close()


def body(number, **more):
    return dict({"detection": alert(number), "alert_id": "alert_%d" % number, "rule": None},
                **more)


# -- the deliverer -----------------------------------------------------------------------


def test_a_resolve_that_waits_is_not_among_the_queued_alerts(tmp_path, restart):
    """What a server of the version before reads as alerts that were opened is the rows
    of the kind `queued`: a closed alert is not one of them."""
    one = restart([sink("one")])
    assert one.deliverer.submit(alert(0), None, "alert_0", action="resolve") is True
    assert one.waiting("queued") == 0, (
        "the resolve of a closed alert waits as a queued alert: a server that does not "
        "know its mark sends it as an alert that was opened")
    assert one.waiting("resolve") == 1 and one.deliverer.pending == 1
    row = one.deliverer.journal.rows("resolve")[0]
    assert (row["sink_id"], row["owner"], row["body"]["alert_id"]) == ("", None, "alert_0")
    assert row["body"]["detection"]["detection_id"] == "det_0000"
    one.deliverer.drain()
    assert events(one) == [("alert.resolved", "det_0000")]
    assert one.waiting() == 0 and one.deliverer.pending == 0


def test_an_alert_that_was_opened_is_a_queued_row_as_before(tmp_path, restart):
    one = restart([sink("one")])
    one.deliverer.submit(alert(0), None, "alert_0")
    assert kinds(one) == ["queued"] and one.deliverer.pending == 1
    one.deliverer.drain()
    assert events(one) == [("alert.triggered", "det_0000")]


def test_alerts_and_resolves_are_sent_in_the_order_they_were_accepted(tmp_path, restart):
    """An alert that is closed before the worker came to it: the destination hears of
    the alert first and of its end second."""
    one = restart([sink("one")])
    one.deliverer.submit(alert(0), None, "alert_0")
    one.deliverer.submit(alert(0), None, "alert_0", action="resolve")
    one.deliverer.submit(alert(1), None, "alert_1")
    assert kinds(one) == ["queued", "resolve", "queued"] and one.deliverer.pending == 3
    one.deliverer.drain()
    assert events(one) == [("alert.triggered", "det_0000"), ("alert.resolved", "det_0000"),
                           ("alert.triggered", "det_0001")]
    assert one.deliverer.pending == 0


def test_alerts_and_resolves_share_the_room_of_the_queue(tmp_path, restart):
    """The queue has room for so many, whatever they are: a kind of its own does not
    give the resolves a second queue of the same size."""
    one = restart([sink("one")], max_queue=2)
    assert one.deliverer.submit(alert(0), None, "alert_0") is True
    assert one.deliverer.submit(alert(0), None, "alert_0", action="resolve") is True
    assert one.deliverer.submit(alert(1), None, "alert_1", action="resolve") is False
    assert one.deliverer.submit(alert(2), None, "alert_2") is False
    assert kinds(one) == ["queued", "resolve"] and one.deliverer.dropped == 2
    assert [(record["action"], record["status"], record["reason"], record["alert_id"])
            for record in one.detections.list_deliveries()] == [
                ("resolve", "failed", "queue_full", "alert_1"),
                ("trigger", "failed", "queue_full", "alert_2")]


def test_a_resolve_the_version_before_wrote_as_a_queued_row_is_sent_as_a_resolve(tmp_path,
                                                                                 restart):
    """A data directory can hold such a row from before the upgrade."""
    one = restart([sink("one")])
    one.deliverer.journal.hold("queued", "", T0, body(0, action="resolve"))
    one.deliverer.drain()
    assert events(one) == [("alert.resolved", "det_0000")]
    assert [record["action"] for record in one.detections.list_deliveries()] == ["resolve"]


def test_a_resolve_that_a_stop_left_is_sent_by_the_next_deliverer(tmp_path, restart):
    one = restart([sink("one")])
    one.deliverer.submit(alert(0), None, "alert_0", action="resolve")
    assert one.deliverer._look() == 1           # in its hands, and then it stops
    one.deliverer.stop(timeout=0)
    assert one.deliverer.waiting == 1 and one.destination.requests == []
    other = restart([sink("one")])
    other.deliverer.drain()
    assert events(other) == [("alert.resolved", "det_0000")] and other.waiting() == 0


# -- the journal -------------------------------------------------------------------------


def test_a_claim_with_a_limit_takes_alerts_and_resolves_oldest_first(journal):
    first = journal.hold("queued", "", T0, body(0))
    second = journal.hold("resolve", "", T0, body(0))
    third = journal.hold("queued", "", T0, body(1))
    held = journal.hold("digest", "snk_one", T0, alert(2))
    one, two, three = Claimant(), Claimant(), Claimant()
    taken = journal.claim(one, limit=2)
    # What a sink holds is taken whole; of what waits for a worker the two oldest.
    assert [(row["seq"], row["kind"]) for row in taken] == [
        (first, "queued"), (second, "resolve"), (held, "digest")]
    assert [row["seq"] for row in journal.claim(two, limit=5)] == [third]
    assert journal.claim(three) == []


def test_as_many_rows_wait_for_a_worker_as_the_caller_allows_of_both_kinds(journal):
    journal.hold("queued", "", T0, body(0), most=2)
    journal.hold("resolve", "", T0, body(0), most=2)
    for kind in ("queued", "resolve"):
        with pytest.raises(Full):
            journal.hold(kind, "", T0, body(1), most=2)
    # What a sink holds has a count of its own.
    journal.hold("digest", "snk_one", T0, alert(2), most=2)
    assert journal.count() == 3


def test_what_is_forgotten_for_a_sink_is_its_digest_and_summary_not_a_resolve(journal):
    """`forget` is for a sink that is gone and for a state that is reset. A resolve
    waits for a worker, as a queued alert does, and stays."""
    journal.hold("queued", "", T0, body(0))
    journal.hold("resolve", "", T0, body(0))
    journal.hold("digest", "snk_one", T0, alert(1))
    journal.hold("summary", "snk_one", T0, alert(2))
    assert journal.forget("snk_one") == 2
    assert [row["kind"] for row in journal.rows()] == ["queued", "resolve"]
    journal.hold("digest", "snk_two", T0, alert(3))
    assert journal.forget(None) == 1
    assert [row["kind"] for row in journal.rows()] == ["queued", "resolve"]
    assert journal.forget("") == 0 and journal.count() == 2
