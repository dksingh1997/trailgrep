"""An alert that is open has its delivery written down, whenever the process is killed.

An alert used to be written first and handed to the deliverer afterwards. A process that
was killed between the two left an alert that was open and that no destination was ever
told about: nothing in the store said that it still had to be sent. The row of the
delivery is written in the transaction that opens the alert now
(`trailgrep.detect.delivery.raise_alert`), so a kill leaves both or neither.

The first tests run a real second process (alert_kill_child.py) that raises an alert in
one of the three ways the server does and is killed with SIGKILL at a chosen moment.
The process of the test is the server that starts on the data directory afterwards.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from journal_fixtures import (RAISER, T0, Destination, alert, backtest_found,  # noqa: E402,F401
                              key_made, key_rule, killed, restart, served, sink,
                              system_alert)

HOWS = ["system", "rule", "backtest"]
#: The digest window the child gives its destination when it is asked to.
DIGEST_SECONDS = 60


class Server(object):
    """The server on a data directory: the one that starts after a kill, or the only one."""

    def __init__(self, folder, moment):
        self.clock = [moment]
        self.destination = Destination()
        self.app, self.service = served(folder, lambda: self.clock[0], self.destination,
                                        rules=[key_rule()])

    def alerts(self):
        return self.service.detections.all_alerts()

    def pending(self):
        """How many alerts wait to be sent, as the status page says it."""
        return self.service.status()["delivery"]["pending"]

    def deliveries(self):
        return [(record["status"], record["detection_id"], record["alert_id"])
                for record in self.service.detections.list_deliveries()]

    def close(self):
        self.service.deliverer.stop(timeout=0)
        self.app.store.close()


@pytest.fixture
def server(tmp_path):
    opened = []

    def make(moment=T0 + 800, folder=tmp_path):
        opened.append(Server(folder, moment))
        return opened[-1]

    yield make
    for one in opened:
        one.close()


# -- a real process, killed ------------------------------------------------------------


@pytest.mark.parametrize("how", HOWS)
def test_an_alert_is_sent_although_its_process_was_killed_before_it_handed_it_over(
        tmp_path, server, how):
    killed(tmp_path, how, "submit", child=RAISER)
    after = server()
    alerts = after.alerts()
    assert len(alerts) == 1 and alerts[0]["status"] == "open"
    assert after.pending() == 1, "an alert is open and nothing says that it is to be sent"
    after.service.drain()
    assert after.destination.sent() == [alerts[0]["detection_id"]]
    assert after.deliveries() == [("delivered", alerts[0]["detection_id"], alerts[0]["id"])]
    assert after.service.drain() == [] and len(after.destination.requests) == 1
    assert after.pending() == 0


@pytest.mark.parametrize("how", HOWS)
@pytest.mark.parametrize("moment", ["opened", "accepted"])
def test_a_kill_while_an_alert_is_written_leaves_it_with_its_delivery_or_not_at_all(
        tmp_path, server, how, moment):
    killed(tmp_path, how, moment, child=RAISER)
    after = server()
    alerts = after.alerts()
    assert after.pending() == len(alerts), "an alert is open and nothing says to send it"
    after.service.drain()
    assert len(after.destination.requests) == len(alerts)
    # The kill came inside the transaction: neither was kept.
    assert alerts == [] and after.app.store.count("detections") == 0


def test_an_alert_that_a_kill_undid_is_raised_again_and_sent_once(tmp_path, server):
    killed(tmp_path, "system", "opened", child=RAISER)
    after = server()
    raised = after.service.raise_system(system_alert(T0))   # the condition still holds
    assert raised is not None and raised["alert_id"] and after.pending() == 1
    after.service.drain()
    assert after.destination.sent() == [raised["detection_id"]] and len(after.alerts()) == 1
    assert after.service.raise_system(system_alert(T0)) is None and after.pending() == 0


def test_an_alert_of_a_killed_process_joins_the_digest_of_its_destination(tmp_path, server):
    killed(tmp_path, "system", "submit", "digest", child=RAISER)
    after = server()
    assert len(after.alerts()) == 1 and after.pending() == 1
    held = after.service.drain()
    assert [record["status"] for record in held] == ["queued"]
    assert after.destination.requests == [] and after.pending() == 0
    after.clock[0] += DIGEST_SECONDS + 1                    # the window is over
    after.service.drain()
    assert after.destination.sent() == [after.alerts()[0]["detection_id"]]
    assert after.service.drain() == [] and len(after.destination.requests) == 1


# -- one process, nothing killed -------------------------------------------------------


def test_every_way_to_raise_an_alert_sends_it_once(tmp_path, server):
    one = server(T0)
    system = one.service.raise_system(system_alert(T0))
    assert one.service.raise_system(system_alert(T0)) is None       # it is there already
    ruled = key_made(one.service, one.clock)
    counts = one.service.open_backtest_alerts(one.service.rules()[0], backtest_found("bob"),
                                              notify=True)
    quiet = one.service.open_backtest_alerts(one.service.rules()[0], backtest_found("carol"))
    assert (len(ruled), counts["opened"], quiet["opened"]) == (1, 1, 1)
    assert len(one.alerts()) == 4 and one.pending() == 3            # one was not to notify
    one.service.drain()
    assert len(one.destination.requests) == 3
    assert {system["detection_id"], ruled[0]["detection_id"]} <= set(one.destination.sent())
    delivered = [alert_id for status, _detection, alert_id in one.deliveries()
                 if status == "delivered"]
    assert len(set(delivered)) == 3 and set(delivered) <= {found["id"] for found in one.alerts()}
    assert one.service.drain() == [] and one.pending() == 0


def test_an_alert_that_cannot_be_written_queues_nothing(tmp_path, server):
    one = server(T0)

    def broken(detection):
        raise RuntimeError("the alert cannot be written")

    one.service.detections.open_alert = broken
    with pytest.raises(RuntimeError):
        one.service.raise_system(system_alert(T0))
    del one.service.detections.open_alert
    assert one.alerts() == [] and one.pending() == 0
    assert one.app.store.count("detections") == 0
    assert one.service.raise_system(system_alert(T0)) is not None and one.pending() == 1


def test_what_fails_after_the_delivery_was_written_down_takes_the_alert_with_it(tmp_path,
                                                                                server):
    one = server(T0)
    accept = one.service.deliverer.accept

    def interrupted(*arguments, **options):
        accept(*arguments, **options)
        raise KeyboardInterrupt()

    one.service.deliverer.accept = interrupted
    with pytest.raises(KeyboardInterrupt):
        one.service.raise_system(system_alert(T0))
    del one.service.deliverer.accept
    assert one.alerts() == [] and one.pending() == 0
    assert one.app.store.count("detections") == 0
    assert one.service.raise_system(system_alert(T0)) is not None and one.pending() == 1


def test_an_alert_the_queue_has_no_room_for_is_open_and_the_refusal_is_recorded(tmp_path,
                                                                                restart):
    from trailgrep.detect.delivery import raise_alert
    one = restart([sink("one")], max_queue=1)
    first = raise_alert(one.deliverer, one.detections.add_alerted, alert(0))
    refused = raise_alert(one.deliverer, one.detections.add_alerted, alert(1))
    assert first is not None and refused is not None
    assert len(one.detections.all_alerts()) == 2
    assert one.waiting("queued") == 1 and one.deliverer.dropped == 1
    assert [(record["status"], record["reason"], record["detection_id"], record["alert_id"])
            for record in one.detections.list_deliveries()] == [
                ("failed", "queue_full", "det_0001", refused["id"])]
    one.deliverer.drain()
    assert one.destination.sent() == ["det_0000"]


def test_a_deliverer_that_only_takes_alerts_gets_the_alert_after_it_was_written(tmp_path,
                                                                                restart):
    from trailgrep.detect.delivery import raise_alert
    one = restart([])

    class Plain(object):
        taken = []

        def submit(self, detection, rule=None, alert_id=None):
            self.taken.append((detection["detection_id"], detection["alert_id"], rule,
                               alert_id, len(one.detections.all_alerts())))
            return True

    plain = Plain()
    opened = raise_alert(plain, one.detections.add_alerted, alert(0),
                         lambda: {"id": "rule-one"})
    assert plain.taken == [("det_0000", opened["id"], {"id": "rule-one"}, opened["id"], 1)]
    # It is there already: nothing is handed over, and the rule is not asked for.
    assert raise_alert(plain, one.detections.add_alerted, alert(0), lambda: 1 / 0) is None
    assert len(plain.taken) == 1
    quiet = alert(1)
    assert raise_alert(None, one.detections.add_alerted, quiet)["id"] == quiet["alert_id"]
    assert len(plain.taken) == 1 and one.waiting() == 0


def test_without_a_journal_an_alert_waits_in_memory_as_before():
    from trailgrep.detect import Deliverer, DetectionStore
    from trailgrep.detect.delivery import raise_alert
    store, destination = DetectionStore(), Destination()
    deliverer = Deliverer(store, [sink("one")], transport=destination,
                          sleep=lambda seconds: None, now=lambda: T0)
    opened = raise_alert(deliverer, store.add_alerted, alert(0), {"id": "rule-one"})
    assert opened is not None and deliverer.pending == 1 and destination.requests == []
    assert raise_alert(deliverer, store.add_alerted, alert(0)) is None
    deliverer.drain()
    assert destination.sent() == ["det_0000"] and deliverer.pending == 0
