"""The alert delivery worker of a server, when the system refused its thread.

When the process took the worker lease, the `detect` service started its delivery
worker once. A system that gave no thread at that moment ("can't start new thread")
left a server that accepted alerts and sent none, for as long as it lived. The stop of
the service raised after it, before the buckets of the stream rules were written.

What holds now: the process that holds the lease asks for the worker again at every
renewal of it (`App.keep_background`), no sooner than
`TRAILGREP_DETECT_DELIVERY_START_RETRY_SECONDS` after the refused start, until it runs.
The detect status and the metrics say meanwhile that the worker is meant to run and
does not, and a stop after a refused start is a stop like any other.
"""

import threading

import pytest
from server_testlib import Client, Clock, make_app
from test_server_platform_metrics import lines_of, page_of

from trailgrep.detect import delivery
from trailgrep.sinks.model import Response

SERVICES = ("trailgrep.detect.service",)
RETRY = delivery.START_RETRY_SECONDS
NAME = "trailgrep-delivery"
WAIT = 10.0                     # for a thread that does run; never reached when it passes
ALERT = {"detection_id": "det_0001", "rule_id": "rule-one", "rule_name": "Rule one",
         "severity": "high", "title": "Rule one matched", "tags": ["test"], "count": 1,
         "_time": "2026-12-20T10:00:00.000Z"}


class Refusing(object):
    """Stands where `threading.Thread.start` is. The first `count` starts of the
    delivery thread are refused the way a system out of threads refuses them."""

    def __init__(self, monkeypatch, count):
        self.left = count
        self.asked = 0
        outer = self
        real = threading.Thread.start

        def start(thread):
            if thread.name == NAME:
                outer.asked += 1
                if outer.left > 0:
                    outer.left -= 1
                    raise RuntimeError("can't start new thread")
            return real(thread)
        monkeypatch.setattr(threading.Thread, "start", start)


class Time(object):
    """The clock a refused start is timed with, moved by hand."""

    def __init__(self):
        self.now = 500.0

    def __call__(self):
        return self.now


@pytest.fixture
def passed(monkeypatch):
    found = Time()
    monkeypatch.setattr(delivery, "_clock", found)
    return found


@pytest.fixture
def served(tmp_path, logs):
    app = make_app(tmp_path, logs=logs, clock=Clock(), config={"scheduler": False},
                   service_modules=SERVICES)
    if "detect" not in app.services:
        pytest.skip("the app runs without the detect service here")
    yield app
    app.coordinator.stop()
    app.close()


def worker(app):
    return app.services["detect"].deliverer


def shown(app):
    """What the detect status says about the worker."""
    found = app.services["detect"].status()["delivery"]
    return found["worker"], found["worker_expected"], found["worker_start_failures"]


def test_the_server_asks_for_the_delivery_worker_again_when_it_renews_its_lease(
        served, logs, monkeypatch, passed):
    threads = Refusing(monkeypatch, 1)
    assert served.coordinator.start(threaded=False) is True     # the lease is taken
    assert threads.asked == 1 and shown(served) == (False, True, 1)
    assert not [line for line in logs if "failed to start" in line]

    assert served.coordinator.step() is True                    # a renewal before its time
    assert threads.asked == 1 and not worker(served).running
    passed.now += RETRY
    assert served.coordinator.step() is True                    # the next renewal
    assert worker(served).running, "nothing started the delivery worker again"
    assert threads.asked == 2 and shown(served) == (True, True, 1)
    told = [line for line in logs if "delivery: the thread that sends alerts" in line]
    assert len(told) == 2 and "could not be started (1 in a row)" in told[0]
    assert told[1].endswith("runs, after 1 refused starts")
    assert served.coordinator.step() is True and threads.asked == 2


def test_the_metrics_say_that_the_worker_is_meant_to_run_and_does_not(
        served, monkeypatch, passed):
    client = Client(served)
    assert client.setup().status == 201
    names = ["trailgrep_alert_delivery_worker_running",
             "trailgrep_alert_delivery_worker_expected",
             "trailgrep_alert_delivery_worker_start_failures_total"]

    def read():
        page = page_of(client)
        return [lines_of(page, name).get("") for name in names]

    assert read() == [0.0, 0.0, 0.0]                            # not started yet
    Refusing(monkeypatch, 2)
    served.start_background()
    assert read() == [0.0, 1.0, 1.0]
    passed.now += RETRY
    served.keep_background()
    assert read() == [0.0, 1.0, 2.0]
    passed.now += RETRY
    served.keep_background()
    assert read() == [1.0, 1.0, 2.0]
    served.stop_background()
    assert read() == [0.0, 0.0, 2.0]


def test_an_alert_that_was_accepted_while_no_thread_was_to_be_had_is_sent_after(
        served, monkeypatch, passed):
    served.store.create("sinks", {"name": "first", "type": "webhook",
                                  "config": {"url": "https://hooks.example.test/first"}},
                        actor="usr_test")
    arrived = threading.Event()
    got = []

    def transport(request):
        got.append(request.json().get("detection_id"))
        arrived.set()
        return Response(200, {}, b"ok")

    worker(served).transport = transport
    worker(served).sleep = lambda seconds: None
    worker(served).start_retry_seconds = 3600.0     # no alert asks before the renewal
    threads = Refusing(monkeypatch, 1)
    served.start_background()
    assert worker(served).submit(dict(ALERT), None, "alert_1")
    assert worker(served).pending == 1 and got == [] and threads.asked == 1
    passed.now += 3600.0
    served.keep_background()
    assert arrived.wait(WAIT), "the alert that waited was not sent"
    assert got == ["det_0001"]


def test_a_stop_after_a_refused_start_writes_the_buckets_of_the_stream_rules(
        served, logs, monkeypatch):
    service = served.services["detect"]
    released = []
    real = service.evaluator.release_stream

    def release(now, *more, **options):
        released.append(now)
        return real(now, *more, **options)

    monkeypatch.setattr(service.evaluator, "release_stream", release)
    Refusing(monkeypatch, 9)
    served.start_background()
    assert shown(served) == (False, True, 1)
    served.stop_background()
    assert len(released) == 1, "the stop of the service ended before the buckets"
    assert not [line for line in logs if "failed to stop" in line]
    assert shown(served) == (False, False, 1)


def test_a_process_without_the_lease_asks_for_no_delivery_thread(served, monkeypatch, passed):
    threads = Refusing(monkeypatch, 0)
    served.keep_background()                        # a standby: nothing was started
    assert threads.asked == 0 and shown(served) == (False, False, 0)
    served.start_background()
    assert threads.asked == 1 and worker(served).running
    served.stop_background()
    passed.now += 10 * RETRY
    served.keep_background()                        # the lease is gone
    assert threads.asked == 1 and shown(served) == (False, False, 0)
