"""An alert that is closed has its resolve written down, whenever the process is killed,
and two closes at the same moment write one.

The alert used to be closed first and its resolve handed to the deliverer afterwards. A
process that was killed between the two left an alert that was closed and that no
destination was ever told about: the incident a pager had opened for it stayed open, and
nothing in the store said that a message was still to be sent. And the status the
alert had was read before the change and outside of it, so two closes at the same
moment both found it open and both queued a resolve.

The close and the row of its resolve are one write transaction now
(`DetectService.update_alert`), and the alert is read inside it.

The tests run real second processes (alert_close_child.py): one that is killed with
SIGKILL at a chosen moment of a close, and two that close the same alert at once. The
process of the test is the server on the data directory afterwards.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from journal_fixtures import (HERE, T0, Destination, ended, key_rule,  # noqa: E402
                              killed, served, started, system_alert, until)

CLOSER = os.path.join(HERE, "alert_close_child.py")
CLOSED = {"status": "closed", "resolution": "true_positive"}
#: How many alerts the two processes of the last test close against each other.
ROUNDS = 10


class Server(object):
    """The server on a data directory: the one that starts after a kill, or the one
    that sends what others wrote down."""

    def __init__(self, folder, moment):
        self.clock = [moment]
        self.destination = Destination()
        self.app, self.service = served(folder, lambda: self.clock[0], self.destination,
                                        rules=[key_rule()])

    def alerts(self):
        return self.service.detections.all_alerts()

    def pending(self):
        """How many messages wait to be sent, as the status page says it."""
        return self.service.status()["delivery"]["pending"]

    def resolves(self):
        """The alerts whose resolve is written down and not sent yet, one per row."""
        rows = self.service.deliverer.journal.rows()
        return sorted(row["body"]["alert_id"] for row in rows
                      if row["body"].get("action") == "resolve")

    def events(self):
        """What the destination was told, message after message."""
        return [(request["headers"].get("X-Trailgrep-Event"), request["body"]["alert_id"])
                for request in self.destination.requests]

    def log(self):
        return [(record["action"], record["status"], record["alert_id"])
                for record in self.service.detections.list_deliveries()]

    def raised(self, connection="con_01"):
        """An alert that was opened here and sent."""
        found = self.service.raise_system(system_alert(T0, connection))
        self.service.drain()
        return found["alert_id"]

    def close(self):
        self.service.deliverer.stop(timeout=0)
        self.app.store.close()


def said(folder, name):
    """Write the file a child waits for."""
    with open(os.path.join(str(folder), name), "w") as out:
        out.write(name + "\n")


@pytest.fixture
def server(tmp_path):
    opened = []

    def make(moment=T0 + 800, folder=tmp_path):
        opened.append(Server(folder, moment))
        return opened[-1]

    yield make
    for one in opened:
        one.close()


# -- a real process, killed while it closes an alert -------------------------------------


def test_a_resolve_is_sent_although_its_process_was_killed_before_it_handed_it_over(
        tmp_path, server):
    killed(tmp_path, "kill", "submit", child=CLOSER)
    after = server()
    alerts = after.alerts()
    assert len(alerts) == 1 and alerts[0]["status"] == "closed"
    assert after.resolves() == [alerts[0]["id"]] and after.pending() == 1, (
        "an alert is closed and nothing says that its destination is to be told")
    after.service.drain()
    assert after.events() == [("alert.resolved", alerts[0]["id"])]
    assert after.log() == [("trigger", "delivered", alerts[0]["id"]),
                           ("resolve", "delivered", alerts[0]["id"])]
    assert after.service.drain() == [] and len(after.destination.requests) == 1
    assert after.pending() == 0


@pytest.mark.parametrize("moment", ["changed", "accepted"])
def test_a_kill_while_an_alert_is_closed_leaves_it_closed_with_its_resolve_or_as_it_was(
        tmp_path, server, moment):
    killed(tmp_path, "kill", moment, child=CLOSER)
    after = server()
    alerts = after.alerts()
    assert len(alerts) == 1
    closed = [alert["id"] for alert in alerts if alert["status"] == "closed"]
    assert after.resolves() == closed, (
        "an alert is closed and nothing says that its destination is to be told")
    # The kill came inside the transaction: neither was kept, and nothing is sent.
    assert closed == [] and alerts[0]["status"] == "open" and after.pending() == 0
    assert after.service.drain() == [] and after.destination.requests == []
    # Whoever closes it again closes it, and the destination is told once.
    assert after.service.update_alert(alerts[0]["id"], dict(CLOSED), None)["status"] == "closed"
    assert after.resolves() == [alerts[0]["id"]]
    after.service.drain()
    assert after.events() == [("alert.resolved", alerts[0]["id"])]
    assert after.pending() == 0


# -- two real processes close one alert at the same moment -------------------------------


def test_two_processes_that_close_an_alert_at_once_queue_one_resolve(tmp_path, server):
    """One process has read the alert, still open, when the other one closes it. The
    one that read it holds the store until its own close is written, so the other
    waits and finds the alert closed."""
    one = server(T0)
    alert_id = one.raised()
    assert one.events() == [("alert.triggered", alert_id)] and one.pending() == 0
    other = started(tmp_path, "meets", child=CLOSER, ready="ready-meets")
    try:
        reader = started(tmp_path, "reads", child=CLOSER, ready="read")
        try:
            said(tmp_path, "meet")
            until(lambda: os.path.exists(os.path.join(str(tmp_path), "met")),
                  what="the second process did not come to its close")
            said(tmp_path, "go")
            assert reader.wait(60) == 0, reader.stdout.read().decode("utf-8", "replace")
        finally:
            ended(reader)
        assert other.wait(60) == 0, other.stdout.read().decode("utf-8", "replace")
    finally:
        ended(other)
    assert [alert["status"] for alert in one.alerts()] == ["closed"]
    assert one.resolves() == [alert_id], (
        "two closes of one alert at the same moment wrote %d resolves down"
        % len(one.resolves()))
    assert one.pending() == 1
    one.service.drain()
    assert one.events() == [("alert.triggered", alert_id), ("alert.resolved", alert_id)]
    assert one.log() == [("trigger", "delivered", alert_id),
                         ("resolve", "delivered", alert_id)]
    assert one.pending() == 0


def test_two_processes_that_close_the_same_alerts_as_fast_as_they_can_queue_one_each(
        tmp_path, server):
    """Nothing is forced here: two processes close the same alerts against each other,
    one from the oldest and one from the newest, so they meet somewhere. Whatever the
    order, every alert is closed and has one resolve."""
    one = server(T0)
    alerts = sorted(one.raised("con_%02d" % number) for number in range(ROUNDS))
    assert len(set(alerts)) == ROUNDS and one.pending() == 0
    racers = []
    try:
        for name in ("up", "down"):
            racers.append(started(tmp_path, "races", name, child=CLOSER,
                                  ready="ready-" + name))
        said(tmp_path, "start")
        for racer in racers:
            assert racer.wait(60) == 0, racer.stdout.read().decode("utf-8", "replace")
    finally:
        for racer in racers:
            ended(racer)
    assert sorted(alert["status"] for alert in one.alerts()) == ["closed"] * ROUNDS
    assert one.resolves() == alerts and one.pending() == ROUNDS
    one.service.drain()
    assert sorted(one.events()[ROUNDS:]) == [("alert.resolved", alert_id)
                                              for alert_id in alerts]
    assert one.pending() == 0


# -- one process, nothing killed ---------------------------------------------------------


def test_what_fails_after_the_resolve_was_written_down_takes_the_close_with_it(tmp_path,
                                                                               server):
    one = server(T0)
    alert_id = one.raised()
    accept = one.service.deliverer.accept

    def interrupted(*arguments, **options):
        accept(*arguments, **options)
        raise KeyboardInterrupt()

    one.service.deliverer.accept = interrupted
    with pytest.raises(KeyboardInterrupt):
        one.service.update_alert(alert_id, dict(CLOSED), None)
    del one.service.deliverer.accept
    assert [alert["status"] for alert in one.alerts()] == ["open"]
    assert one.resolves() == [] and one.pending() == 0
    assert one.service.update_alert(alert_id, dict(CLOSED), None)["status"] == "closed"
    assert one.resolves() == [alert_id] and one.pending() == 1


def test_a_close_that_is_refused_writes_no_resolve_down(tmp_path, server):
    """The change is refused as a whole (a resolution that does not exist): the alert
    stays open and nothing waits."""
    from trailgrep.detect.store import AlertError
    one = server(T0)
    alert_id = one.raised()
    with pytest.raises(AlertError):
        one.service.update_alert(alert_id, {"status": "closed", "resolution": "no such"},
                                 None)
    assert [alert["status"] for alert in one.alerts()] == ["open"]
    assert one.resolves() == [] and one.pending() == 0
    assert one.service.update_alert("alert_that_is_not_there", dict(CLOSED), None) is None
    assert one.resolves() == [] and one.pending() == 0


def test_the_close_is_committed_before_the_worker_is_told(tmp_path, server):
    """`submit` wakes the worker. It comes after the transaction, so that a worker that
    looks at once finds the row, and a close never waits for a delivery."""
    one = server(T0)
    alert_id = one.raised()
    seen = []
    submit = one.service.deliverer.submit

    def told(detection, rule=None, alert_id=None, ticket=None, action="trigger"):
        depth = getattr(one.app.store._local, "depth", 0)
        seen.append((action, ticket is not None and ticket > 0, depth, one.resolves()))
        return submit(detection, rule, alert_id, ticket=ticket, action=action)

    one.service.deliverer.submit = told
    one.service.update_alert(alert_id, dict(CLOSED), None)
    assert seen == [("resolve", True, 0, [alert_id])]
