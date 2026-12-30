"""A resolve that a sink cannot take now waits for it and is sent when it can.

Closing an alert tells its sinks. A sink whose rate limit was used up in that minute
answered `rate_limited`, and the resolve was counted into the rate-limit summary as if
it were an alert that was held back: the summary said "1 alert was held back", and the
destination was never told that the alert is closed. A sink whose circuit was open
answered `circuit_open`, and that record was all that came of it. Either way the
incident a pager had opened for the alert stayed open for good.

Such a resolve is written into the delivery journal for that sink now
(`held.RESOLVE_HELD`), and every flush offers it to the sink again: it goes out when the
minute is over, or when the circuit lets a message through and the destination takes
it. It is not part of any summary.

Deliverers of this process on a metadata store in a folder, a clock the test moves and
destinations that answer what the test says. Nothing is timed. The last tests run a
real second process (alert_close_child.py) that is killed with SIGKILL while a resolve
waits for its destination.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from journal_fixtures import (HERE, ONE, T0, Destination, alert, key_rule,  # noqa: E402,F401
                              killed, restart, served, sink, system_alert)

from trailgrep.detect import delivery  # noqa: E402
from trailgrep.detect.held import Claimant, Journal  # noqa: E402
from trailgrep.store import Store  # noqa: E402

CLOSER = os.path.join(HERE, "alert_close_child.py")

MINUTE = 61
#: The cool-down of the circuit of the sinks here, and a little more.
COOL = 61
#: Longer than any claim lasts without a sign of life.
QUIET = 600
DOWN = dict(breaker_threshold=1, breaker_cooldown_seconds=60, max_retries=0)


def events(one):
    """What the destination was told, message after message: the event, and the alert
    (for a summary: the alerts it lists)."""
    out = []
    for request in one.destination.requests:
        body = request["body"]
        out.append((request["headers"].get("X-Trailgrep-Event"),
                    [item["detection_id"] for item in body["alerts"]] if "alerts" in body
                    else body["detection_id"]))
    return out


def log(one, action="resolve"):
    return [(record["status"], record["reason"], record["detection_id"])
            for record in one.detections.list_deliveries() if record["action"] == action]


def opened(one, number):
    """An alert that was opened here and offered to the sinks."""
    one.deliverer.submit(alert(number), None, "alert_%d" % number)
    return one.deliverer.drain()


def closed(one, number):
    """The alert was closed: its resolve is offered to the sinks."""
    one.deliverer.submit(alert(number), None, "alert_%d" % number, action="resolve")
    return [(record["status"], record["reason"]) for record in one.deliverer.drain()]


def limited(restart, limit=2, **options):
    """A deliverer whose one sink has sent as much as its minute allows."""
    one = restart([sink("one", rate_limit_per_minute=limit)], **options)
    for number in range(limit):
        opened(one, number)
    assert len(one.destination.requests) == limit
    return one


def broken(restart, *answers, **options):
    """A deliverer whose one sink took an alert and then failed, which opened its
    circuit. The destination answers what `answers` says after that."""
    one = restart([sink("one", **DOWN)], 200, 503, *answers, **options)
    opened(one, 0)
    opened(one, 1)
    assert [record["status"] for record in one.detections.list_deliveries()] == [
        "delivered", "failed"]
    return one


# -- the rate limit ----------------------------------------------------------------------


def test_a_resolve_over_the_limit_waits_and_is_sent_when_the_minute_is_over(tmp_path, restart):
    one = limited(restart)
    assert closed(one, 0) == [("queued", "rate_limit")]
    assert one.waiting("resolve_held") == 1 and len(one.destination.requests) == 2
    assert one.waiting("summary") == 0, "the resolve was counted as an alert held back"
    assert one.deliverer.flush() == [] and len(one.destination.requests) == 2
    one.clock[0] += MINUTE
    sent = one.deliverer.flush()
    assert events(one)[2:] == [("alert.resolved", "det_0000")], (
        "the minute is over and the destination was told %r" % (events(one)[2:],))
    assert [(record["action"], record["status"], record["alert_id"]) for record in sent] == [
        ("resolve", "delivered", "alert_0")]
    assert log(one) == [("queued", "rate_limit", "det_0000"), ("delivered", None, "det_0000")]
    assert one.waiting() == 0
    assert one.deliverer.flush() == [] and len(one.destination.requests) == 3


def test_the_summary_of_a_minute_names_the_alerts_held_back_and_no_resolve(tmp_path, restart):
    one = limited(restart, limit=1)
    assert [record["status"] for record in opened(one, 1)] == ["rate_limited"]
    assert closed(one, 0) == [("queued", "rate_limit")]
    assert (one.waiting("summary"), one.waiting("resolve_held")) == (1, 1)
    one.clock[0] += MINUTE
    one.deliverer.flush()
    # The summary is the first message of the new minute, and all the limit allows.
    assert events(one)[1:] == [("alert.rate_limit_summary", ["det_0001"])]
    assert one.destination.requests[1]["body"]["suppressed_count"] == 1
    assert one.waiting("resolve_held") == 1
    one.clock[0] += MINUTE
    one.deliverer.flush()
    assert events(one)[2:] == [("alert.resolved", "det_0000")] and one.waiting() == 0


def test_an_alert_that_comes_first_takes_the_room_of_the_new_minute(tmp_path, restart):
    """New alerts go first: the resolve that waits is sent in the first minute that
    leaves room for it."""
    one = limited(restart, limit=1)
    assert closed(one, 0) == [("queued", "rate_limit")]
    one.clock[0] += MINUTE
    assert [record["status"] for record in opened(one, 1)] == ["delivered"]
    assert one.deliverer.flush() == [] and one.waiting("resolve_held") == 1
    one.clock[0] += MINUTE
    one.deliverer.flush()
    assert events(one)[1:] == [("alert.triggered", "det_0001"), ("alert.resolved", "det_0000")]
    assert one.waiting() == 0


def test_a_resolve_of_an_alert_that_was_held_back_is_not_taken_for_that_alert(tmp_path,
                                                                              restart):
    """The alert waits for the summary of one deliverer. Another one, which knows no
    minute of the sink, is offered its resolve: that is a message of its own, not the
    alert that the journal has as held back, and it goes out."""
    one = limited(restart, limit=1)
    opened(one, 1)                                      # held back: it waits in the journal
    assert one.waiting("summary") == 1
    other = restart([sink("one", rate_limit_per_minute=1)], clock=one.clock)
    assert closed(other, 1) == [("delivered", None)]
    assert events(other) == [("alert.resolved", "det_0001")]
    assert one.waiting("summary") == 1 and one.waiting("resolve_held") == 0


def test_without_a_journal_a_resolve_over_the_limit_is_in_no_summary(tmp_path):
    """A deliverer on a store in memory has nowhere to keep it: the record says
    `rate_limited`, and no summary is made of it."""
    from trailgrep.detect import Deliverer, DetectionStore
    store, destination, clock = DetectionStore(), Destination(), [T0]
    deliverer = Deliverer(store, [sink("one", rate_limit_per_minute=1)], transport=destination,
                          sleep=lambda seconds: None, now=lambda: clock[0])
    deliverer.submit(alert(0), None, "alert_0")
    deliverer.submit(alert(0), None, "alert_0", action="resolve")
    assert [(record["action"], record["status"]) for record in deliverer.drain()] == [
        ("trigger", "delivered"), ("resolve", "rate_limited")]
    clock[0] += MINUTE
    assert deliverer.flush(force=True) == [] and len(destination.requests) == 1


def test_the_sinks_alone_hold_a_resolve_back_and_count_it_into_no_summary():
    from trailgrep import sinks as sink_api
    state, destination, clock = sink_api.DeliveryState(), Destination(), [T0]
    limited_sink = sink("one", rate_limit_per_minute=1)

    def offered(number, action):
        return sink_api.deliver(alert(number), limited_sink, destination, lambda seconds: None,
                                lambda: clock[0], action=action, state=state).status

    assert offered(0, "trigger") == "delivered"
    assert offered(0, "resolve") == "rate_limited"
    assert offered(1, "trigger") == "rate_limited"
    assert state.rates["snk_one"]["held_count"] == 1
    clock[0] += MINUTE
    # The summary goes out first and is all that this minute allows.
    assert offered(0, "resolve") == "rate_limited"
    summary = destination.requests[1]["body"]
    assert [item["detection_id"] for item in summary["alerts"]] == ["det_0001"]
    assert summary["suppressed_count"] == 1 and len(destination.requests) == 2
    clock[0] += MINUTE
    assert offered(0, "resolve") == "delivered" and len(destination.requests) == 3


# -- the circuit breaker -----------------------------------------------------------------


def test_a_resolve_for_an_open_circuit_waits_and_is_sent_when_it_closes(tmp_path, restart):
    one = broken(restart, 503, 200)
    assert closed(one, 0) == [("queued", "circuit_open")]
    assert one.waiting("resolve_held") == 1 and len(one.destination.requests) == 2
    assert one.deliverer.flush() == [] and len(one.destination.requests) == 2
    one.clock[0] += COOL
    # The cool-down is over: the resolve is the one trial, and the destination is
    # still down. It goes on waiting, and the circuit is open again.
    assert one.deliverer.flush() == []
    assert events(one)[2:] == [("alert.resolved", "det_0000")]
    assert one.waiting("resolve_held") == 1
    assert one.deliverer.flush() == [] and len(one.destination.requests) == 3
    one.clock[0] += COOL
    sent = one.deliverer.flush()
    assert events(one)[3:] == [("alert.resolved", "det_0000")]
    assert [(record["action"], record["status"]) for record in sent] == [
        ("resolve", "delivered")]
    assert log(one) == [("queued", "circuit_open", "det_0000"),
                        ("delivered", None, "det_0000")]
    assert one.waiting() == 0


def test_every_resolve_that_waited_goes_out_once_the_circuit_is_closed(tmp_path, restart):
    one = broken(restart)
    opened_before = len(one.destination.requests)
    for number in (0, 1, 2):
        assert closed(one, number) == [("queued", "circuit_open")]
    assert one.waiting("resolve_held") == 3
    one.clock[0] += COOL
    one.deliverer.flush()
    assert events(one)[opened_before:] == [("alert.resolved", "det_%04d" % number)
                                           for number in (0, 1, 2)]
    assert one.waiting() == 0


def test_a_flush_ends_so_many_resolves_that_waited_and_the_next_goes_on(tmp_path, restart,
                                                                       monkeypatch):
    """A sink that takes messages again after a long time has many: the worker goes
    back to the alerts in its queue between two parts of them."""
    monkeypatch.setattr(delivery, "RESOLVES_A_FLUSH", 2)
    one = broken(restart)
    for number in (0, 1, 2):
        closed(one, number)
    one.clock[0] += COOL
    assert len(one.deliverer.flush()) == 2 and one.waiting("resolve_held") == 1
    assert len(one.deliverer.flush()) == 1 and one.waiting() == 0
    assert events(one)[2:] == [("alert.resolved", "det_%04d" % number) for number in (0, 1, 2)]


def test_a_resolve_that_is_being_sent_again_stays_with_its_deliverer_through_a_stop(
        tmp_path, restart):
    """A stop gives back what a deliverer holds, but not what its worker is sending at
    that moment (`Journal.release` with `busy`): the row is marked so while it is out."""
    one = broken(restart)
    assert closed(one, 0) == [("queued", "circuit_open")]
    row = one.deliverer.journal.rows("resolve_held")[0]["seq"]
    seen = []
    send = one.destination.__call__

    class Watching(type(one.destination)):
        def __call__(self, request):
            seen.append(one.deliverer._busy)
            return send(request)

    one.destination.__class__ = Watching
    one.clock[0] += COOL
    one.deliverer.flush()
    assert seen == [row] and one.deliverer._busy is None and one.waiting() == 0


def test_a_resolve_that_is_the_trial_of_an_open_circuit_and_fails_waits(tmp_path, restart):
    """It arrives when the cool-down is over, so it is let through with one attempt. The
    destination is still down: the circuit opens again, and the resolve waits for it."""
    one = broken(restart, 503, 200)
    one.clock[0] += COOL
    assert closed(one, 0) == [("queued", "circuit_open")]
    assert events(one)[2:] == [("alert.resolved", "det_0000")]
    assert one.waiting("resolve_held") == 1
    one.clock[0] += COOL
    one.deliverer.flush()
    assert events(one)[3:] == [("alert.resolved", "det_0000")] and one.waiting() == 0
    assert log(one) == [("queued", "circuit_open", "det_0000"),
                        ("delivered", None, "det_0000")]


def test_a_resolve_the_destination_refuses_for_itself_does_not_wait(tmp_path, restart):
    """A 400 says that this message is refused, not that the destination is down: it
    does not open the circuit, and the outcome stands."""
    one = broken(restart, 400)
    assert closed(one, 0) == [("queued", "circuit_open")]
    one.clock[0] += COOL
    sent = one.deliverer.flush()
    assert [(record["status"], record["reason"]) for record in sent] == [("failed", "http_400")]
    assert one.waiting() == 0 and one.deliverer.flush() == []


def test_a_resolve_that_fails_with_its_retries_for_a_closed_circuit_is_final_as_before(
        tmp_path, restart):
    one = restart([sink("one", breaker_threshold=1, breaker_cooldown_seconds=60,
                        max_retries=1)], 200, 503, 503)
    opened(one, 0)
    assert closed(one, 0) == [("failed", "http_503")]
    assert one.waiting() == 0 and len(one.destination.requests) == 3


# -- what becomes of one that waits ------------------------------------------------------


def test_a_sink_holds_the_resolve_of_an_alert_once(tmp_path, restart):
    """Closed, opened again and closed again while the sink cannot take it: one row,
    one record that says so, and one message in the end."""
    one = broken(restart)
    assert closed(one, 0) == [("queued", "circuit_open")]
    assert closed(one, 0) == []
    assert one.waiting("resolve_held") == 1
    one.clock[0] += COOL
    one.deliverer.flush()
    assert events(one)[2:] == [("alert.resolved", "det_0000")]
    assert log(one) == [("queued", "circuit_open", "det_0000"),
                        ("delivered", None, "det_0000")]


def test_a_resolve_that_waits_is_sent_by_the_deliverer_that_takes_over(tmp_path, restart):
    one = limited(restart)
    assert closed(one, 0) == [("queued", "rate_limit")]
    other = restart([sink("one", rate_limit_per_minute=2)], clock=one.clock)
    assert other.deliverer.flush() == [] and other.destination.requests == []   # not its own
    one.deliverer.stop(timeout=0)
    sent = other.deliverer.flush()
    assert [(record["action"], record["status"]) for record in sent] == [
        ("resolve", "delivered")]
    assert events(other) == [("alert.resolved", "det_0000")] and other.waiting() == 0
    one.clock[0] += MINUTE
    assert one.deliverer.flush() == [] and len(one.destination.requests) == 2


def test_a_resolve_that_waits_outlives_a_deliverer_that_is_gone(tmp_path, restart):
    """The deliverer that held it gives no sign of life any more (its process was
    killed): the next one takes the row over and sends it."""
    one = limited(restart, claim_seconds=60)
    assert closed(one, 0) == [("queued", "rate_limit")]
    other = restart([sink("one", rate_limit_per_minute=2)], clock=one.clock, claim_seconds=60)
    one.clock[0] += QUIET
    other.deliverer.flush()
    assert events(other) == [("alert.resolved", "det_0000")] and other.waiting() == 0
    assert one.deliverer.flush() == [] and len(one.destination.requests) == 2


def test_a_resolve_that_waits_for_a_sink_that_was_removed_is_recorded_as_failed(tmp_path,
                                                                                restart):
    sinks = [sink("one", **DOWN)]
    one = restart(lambda: list(sinks), 200, 503)
    opened(one, 0)
    opened(one, 1)
    assert closed(one, 0) == [("queued", "circuit_open")]
    del sinks[:]
    one.clock[0] += COOL
    done = one.deliverer.flush()
    assert [(record["status"], record["reason"], record["sink_id"], record["alert_id"])
            for record in done] == [("failed", "unknown_sink", "snk_one", "alert_0")]
    assert one.waiting() == 0 and len(one.destination.requests) == 2


def test_a_resolve_that_waited_too_long_is_given_up_and_recorded(tmp_path, restart,
                                                                 monkeypatch):
    monkeypatch.setattr(delivery, "RESOLVE_HOLD_SECONDS", 300.0)
    one = broken(restart, 503, 503, 503, 503, 503)
    assert closed(one, 0) == [("queued", "circuit_open")]
    one.clock[0] += 299
    assert one.deliverer.flush() == [] and one.waiting("resolve_held") == 1
    one.clock[0] += 2
    done = one.deliverer.flush()
    assert [(record["status"], record["reason"], record["alert_id"]) for record in done] == [
        ("failed", "hold_expired", "alert_0")]
    assert one.waiting() == 0
    before = len(one.destination.requests)
    one.clock[0] += COOL
    assert one.deliverer.flush() == [] and len(one.destination.requests) == before


def test_the_time_a_resolve_waits_is_a_setting_with_a_range():
    assert delivery.RESOLVE_HOLD_VARIABLE == "TRAILGREP_DETECT_RESOLVE_HOLD_SECONDS"
    read = delivery._seconds
    bounds = (delivery.DEFAULT_RESOLVE_HOLD_SECONDS, delivery.LEAST_RESOLVE_HOLD_SECONDS,
              delivery.MOST_RESOLVE_HOLD_SECONDS)
    assert bounds == (86400.0, 60.0, 2592000.0)
    assert delivery.RESOLVE_HOLD_SECONDS == read(delivery.RESOLVE_HOLD_VARIABLE, *bounds)
    name = "TRAILGREP_DETECT_RESOLVE_HOLD_SECONDS_FOR_THIS_TEST"
    for text, found in (("", 86400.0), ("3600", 3600.0), ("1", 60.0), ("1e9", 2592000.0),
                        ("soon", 86400.0), ("nan", 86400.0)):
        os.environ[name] = text
        try:
            assert read(name, *bounds) == found, text
        finally:
            del os.environ[name]


# -- an alert that is open again ---------------------------------------------------------


def stored(one, number):
    """An alert in the store of a deliverer, closed, and its resolve offered."""
    found = one.detections.add_alerted(alert(number))
    one.deliverer.submit(dict(alert(number), alert_id=found["id"]), None, found["id"])
    one.deliverer.drain()
    one.detections.update_alert(found["id"], {"status": "closed"}, None, one.clock[0])
    one.deliverer.submit(dict(alert(number), alert_id=found["id"]), None, found["id"],
                         action="resolve")
    return found["id"]


def test_a_resolve_that_waits_is_not_sent_for_an_alert_that_is_open_again(tmp_path, restart):
    one = restart([sink("one", **DOWN)], 503)
    alert_id = stored(one, 0)                           # its alert failed: the circuit is open
    assert [(record["status"], record["reason"]) for record in one.deliverer.drain()] == [
        ("queued", "circuit_open")]
    one.detections.update_alert(alert_id, {"status": "open"}, None, one.clock[0])
    one.clock[0] += COOL
    done = one.deliverer.flush()
    assert [(record["status"], record["reason"], record["alert_id"]) for record in done] == [
        ("skipped", "alert_reopened", alert_id)]
    assert one.waiting() == 0 and len(one.destination.requests) == 1


def test_a_resolve_in_the_queue_is_not_sent_for_an_alert_that_is_open_again(tmp_path,
                                                                            restart):
    """Closed and opened again before the worker came to it."""
    one = restart([sink("one")])
    alert_id = stored(one, 0)
    one.detections.update_alert(alert_id, {"status": "open"}, None, one.clock[0])
    assert [(record["action"], record["status"], record["reason"])
            for record in one.deliverer.drain()] == [("resolve", "skipped", "alert_reopened")]
    assert events(one) == [("alert.triggered", "det_0000")]
    # Closed once more: now the destination is told.
    one.detections.update_alert(alert_id, {"status": "closed"}, None, one.clock[0])
    one.deliverer.submit(dict(alert(0), alert_id=alert_id), None, alert_id, action="resolve")
    one.deliverer.drain()
    assert events(one)[1:] == [("alert.resolved", "det_0000")]


# -- through the detection service ---------------------------------------------------------


def test_closing_an_alert_whose_sink_is_at_its_limit_tells_it_a_minute_later(tmp_path):
    clock, destination = [T0], Destination()
    app, service = served(tmp_path, lambda: clock[0], destination, rules=[key_rule()],
                          destination=dict(ONE, rate_limit_per_minute=1))
    try:
        first = service.raise_system(system_alert(T0, "con_01"))
        service.drain()
        closed_alert = service.update_alert(first["alert_id"], {"status": "closed"}, None)
        assert closed_alert["status"] == "closed"
        service.drain()
        held = [(record["action"], record["status"], record["reason"])
                for record in service.detections.list_deliveries(alert_id=first["alert_id"])]
        assert held == [("trigger", "delivered", None), ("resolve", "queued", "rate_limit")]
        assert len(destination.requests) == 1
        clock[0] += MINUTE
        service.drain()
        assert [request["headers"]["X-Trailgrep-Event"] for request in destination.requests] \
            == ["alert.triggered", "alert.resolved"]
        assert [(record["action"], record["status"]) for record in
                service.detections.list_deliveries(alert_id=first["alert_id"])][-1] == (
                    "resolve", "delivered")
        assert service.deliverer.journal.count() == 0
    finally:
        service.deliverer.stop(timeout=0)
        app.store.close()


# -- a real process, killed while a resolve waits ------------------------------------------


@pytest.mark.parametrize("cause, reason", [("limit", "rate_limit"), ("circuit", "circuit_open")])
def test_a_resolve_that_waited_for_its_sink_is_sent_although_its_process_was_killed(
        tmp_path, cause, reason):
    killed(tmp_path, "held", cause, "waiting", child=CLOSER)
    clock, destination = [T0 + 800], Destination()
    app, service = served(tmp_path, lambda: clock[0], destination, rules=[key_rule()])
    try:
        alerts = {found["status"]: found["id"] for found in service.detections.all_alerts()}
        assert [row["kind"] for row in service.deliverer.journal.rows()] == ["resolve_held"]
        before = [(record["action"], record["status"], record["reason"]) for record in
                  service.detections.list_deliveries(alert_id=alerts["closed"])]
        assert before == [("trigger", "delivered", None), ("resolve", "queued", reason)]
        service.drain()
        assert [(request["headers"]["X-Trailgrep-Event"], request["body"]["alert_id"])
                for request in destination.requests] == [("alert.resolved", alerts["closed"])]
        after = [(record["action"], record["status"]) for record in
                 service.detections.list_deliveries(alert_id=alerts["closed"])]
        assert after == [("trigger", "delivered"), ("resolve", "queued"),
                         ("resolve", "delivered")]
        assert service.deliverer.journal.count() == 0
        assert service.drain() == [] and len(destination.requests) == 1
    finally:
        service.deliverer.stop(timeout=0)
        app.store.close()


def test_a_kill_while_a_resolve_is_written_down_for_its_sink_does_not_lose_it(tmp_path):
    """The row for the sink and the record that says so are one transaction, and the
    kill undoes both. The resolve is still in the queue of the process that is gone:
    the next one takes it up and offers it to the sink."""
    killed(tmp_path, "held", "limit", "holding", child=CLOSER)
    clock, destination = [T0 + 800], Destination()
    app, service = served(tmp_path, lambda: clock[0], destination, rules=[key_rule()])
    try:
        assert [row["kind"] for row in service.deliverer.journal.rows()] == ["resolve"]
        assert [(record["action"], record["status"]) for record in
                service.detections.list_deliveries()] == [("trigger", "delivered")]
        service.drain()
        assert [request["headers"]["X-Trailgrep-Event"] for request in destination.requests] \
            == ["alert.resolved"]
        assert [(record["action"], record["status"]) for record in
                service.detections.list_deliveries()] == [("trigger", "delivered"),
                                                          ("resolve", "delivered")]
        assert service.deliverer.journal.count() == 0
    finally:
        service.deliverer.stop(timeout=0)
        app.store.close()


# -- the journal -------------------------------------------------------------------------


def test_the_journal_lists_what_a_claimant_holds_without_reading_it(tmp_path):
    store = Store(os.path.join(str(tmp_path), "meta.db"))
    try:
        journal = Journal(store, lambda: T0)
        me, other = Claimant(), Claimant()
        body = {"detection_id": "det_0000", "detection": alert(0), "alert_id": "alert_0"}
        first, written = journal.hold_once("resolve_held", "snk_one", T0, body, owner=me)
        again, twice = journal.hold_once("resolve_held", "snk_one", T0 + 5, body, owner=other)
        assert (written, twice, again) == (True, False, first)      # held once for a sink
        second = journal.hold_once("resolve_held", "snk_two", T0 + 9, body, owner=me)[0]
        theirs = journal.hold_once("resolve_held", "snk_one", T0, dict(body, detection_id="x"),
                                   owner=other)[0]
        journal.hold("digest", "snk_one", T0, alert(1), owner=me)
        assert journal.listed("resolve_held", me) == [(first, "snk_one", T0),
                                                      (second, "snk_two", T0 + 9)]
        assert journal.listed("resolve_held", other) == [(theirs, "snk_one", T0)]
        assert journal.read(me, first)["alert_id"] == "alert_0"
        assert journal.read(other, first) is None and journal.read(me, theirs) is None
        # It is not what a sink holds for its digest or its summary, and no worker's.
        assert journal.forget("snk_one") == 1 and journal.count("resolve_held") == 3
        journal.release(me)
        third = Claimant()
        assert sorted(row["seq"] for row in journal.claim(third, limit=0)) == [first, second]
        assert journal.read(me, first) is None and journal.read(third, first) is not None
        assert journal.drop([first]) == 1 and journal.read(third, first) is None
    finally:
        store.close()
