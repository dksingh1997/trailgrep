"""The watchdog of a whole server while its engine answers nothing at all.

The watchdog hands an alert to the detect service, which writes it to the store, queues
its delivery and gives the detection to the writer of the system indexes. Here all
three are the real ones, and every call of the engine hangs: its health call, its
listing, and every read and write. The watchdog still ends each check, raises the alert
for the engine and the one for the dead scheduler, and clears the first when the engine
answers again.

The engine hangs on an event the test holds, so a call that the test has not released
cannot come back. Nothing opens a socket.
"""

import collections
import threading

import pytest
from server_testlib import make_app

from trailgrep.health import probe
from trailgrep.health.platform import ENGINE, SCHEDULER

SHORT = 0.05        # a bound for a call that is known to hang
LONG = 30.0         # a bound that a call released by the test never reaches
GB = 1000 ** 3
Usage = collections.namedtuple("Usage", "total used free")
SERVICES = ("trailgrep.sysindex.service", "trailgrep.detect.service",
            "trailgrep.health.service")
OPEN = ["open", "acknowledged"]


def answered(seconds, call):
    """`(True, value)` when `call()` returned within `seconds`, else `(False, None)`."""
    box = []
    thread = threading.Thread(target=lambda: box.append(call()), daemon=True)
    thread.start()
    thread.join(seconds)
    return (True, box[0]) if box else (False, None)


@pytest.fixture
def stuck(tmp_path, monkeypatch):
    """(app, monitor, release, calls): a server with the detect service and the system
    indexes whose engine, from here on, hangs in every call until `release` is set."""
    app = make_app(tmp_path, route_modules=("core", "auth", "admin", "health"),
                   service_modules=SERVICES)
    monitor = app.services["health"].platform
    monitor.disk_usage = lambda path: Usage(100 * GB, 50 * GB, 50 * GB)
    release, calls = threading.Event(), collections.Counter()

    def hanging(name, real):
        def call(*args, **kwargs):
            calls[name] += 1
            release.wait(60.0)          # the test releases it long before that
            return real(*args, **kwargs)
        return call
    for name in dir(app.engine):
        real = getattr(app.engine, name)
        if not name.startswith("_") and callable(real):
            monkeypatch.setattr(app.engine, name, hanging(name, real))
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    app.scheduler.expected = True       # the loop is meant to run, and its thread is dead
    yield app, monitor, release, calls
    release.set()
    app.close()


def open_alerts(app, rule_id):
    return app.store.count("alerts", {"rule_id": rule_id, "status": OPEN})


def test_the_watchdog_raises_both_alerts_while_every_call_of_the_engine_hangs(stuck):
    app, monitor, release, calls = stuck
    now = app.now()
    came_back, first = answered(30.0, lambda: monitor.check(now))
    assert came_back, "the first check waits for the engine: %r" % (dict(calls),)
    assert [change["rule_id"] for change in first] == [SCHEDULER]
    assert first[0]["delivered_to"] == "detect" and open_alerts(app, SCHEDULER) == 1

    came_back, second = answered(30.0, lambda: monitor.check(now + 30))
    assert came_back, "the second check waits for the engine: %r" % (dict(calls),)
    assert [(change["rule_id"], change["change"]) for change in second] == [(ENGINE, "raised")]
    assert second[0]["delivered_to"] == "detect" and open_alerts(app, ENGINE) == 1
    status = monitor.status()
    assert status["checking_since"] is None and status["active"] == 2
    assert all(item["notified"] for item in status["items"][:2])
    # The watchdog asked the engine once; what the alerts needed did not wait for it.
    assert calls["health"] == 1 and not release.is_set()


def test_the_alert_for_the_engine_is_cleared_when_it_answers_again(stuck, monkeypatch):
    app, monitor, release, calls = stuck
    now = app.now()
    for moment in (now, now + 30):
        came_back, _ = answered(30.0, lambda moment=moment: monitor.check(moment))
        assert came_back
    assert open_alerts(app, ENGINE) == 1
    release.set()
    assert probe.probe(app, "engine").settle(10.0)
    monkeypatch.setattr(probe, "ENGINE_SECONDS", LONG)
    came_back, cleared = answered(30.0, lambda: monitor.check(now + 60))
    assert came_back
    assert [(change["rule_id"], change["change"]) for change in cleared] == [(ENGINE, "cleared")]
    assert open_alerts(app, ENGINE) == 0 and open_alerts(app, SCHEDULER) == 1
