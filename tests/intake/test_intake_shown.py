"""What the syslog intake shows of its threads: the metrics page and the health answer.

A listener that is `failed` takes nothing in, and without the thread that stores the
buffered lines they are stored late. Both were in the server's log and in the
listener's own answer only: the metrics page had nothing about them, and the health
answer said that all was normal.

What holds: both are on the metrics page of the process that runs the listeners, the
sources check of the health answer says them in words in every process of the install,
and both go back once the thread can be started again. Scripted sockets and a `spawn`
that starts nothing, as in `test_intake_threads.py`; the flusher tests start the real
thread and wait for it to end with `join`.
"""

import errno
import json
import os
import re

import pytest

from test_intake_threads import (NO_THREAD, Shortage, Spawn, made, read, started,
                                 tls_fields, with_flusher)
from trailgrep.health.checks import check_sources, run_check
from trailgrep.health.service import HealthService
from trailgrep.intake import listeners as listeners_module
from trailgrep.intake import service as service_module
from trailgrep.intake.service import IntakeService
from trailgrep.server.metrics import Metrics
from trailgrep.server.selfmetrics import register_collectors

URL = "/v1/intake/listeners"
FLUSHER = ("trailgrep_intake_flusher_running",
           "trailgrep_intake_flusher_start_failures_total",
           "trailgrep_intake_flusher_restarts_total")
LISTENER = ("trailgrep_intake_listener_listening",
            "trailgrep_intake_listener_start_failures_total",
            "trailgrep_intake_listener_restarts_total")
NOT_LISTENING = "1 syslog listener is not listening"
STORED_LATE = "syslog lines are stored late"


def page(app):
    """The text of the metrics page: the server's registry with the server's own
    collectors. `FakeApp` has no registry of its own, so it gets one here."""
    if getattr(app, "metrics", None) is None:
        app.metrics = Metrics()
        register_collectors(app)
    return app.metrics.render()


def lines_of(text, name):
    """The sample lines of one metric: `{labels text or "": value}`."""
    found = {}
    for line in text.splitlines():
        match = re.match(r"^%s(\{.*\})? (\S+)$" % re.escape(name), line)
        if match:
            found[match.group(1) or ""] = float(match.group(2))
    return found


def flusher_lines(app):
    """`[running, start failures, restarts]`, each as the page has it."""
    text = page(app)
    return [lines_of(text, name) for name in FLUSHER]


def listener_lines(app):
    """`[listening, start failures, restarts]`, each `{labels: value}`."""
    text = page(app)
    return [lines_of(text, name) for name in LISTENER]


def label(listener):
    return '{listener="%s",protocol="%s"}' % (listener["id"], listener["protocol"])


def sources(health):
    """`(the sources part of the health answer, the whole answer)`, read now."""
    answer = health.overall(refresh=True)
    (part,) = [found for found in answer["components"] if found["id"] == "sources"]
    return part, answer


def said_of_sources(answer):
    """The changes of level of the sources check, oldest first."""
    return [entry["level"] for entry in reversed(answer["history"])
            if entry["id"] == "sources"]


# -- a listener ---------------------------------------------------------------------------


@pytest.mark.parametrize("protocol", ["udp", "tcp", "tls"])
def test_a_listener_no_thread_can_be_started_for_is_on_the_metrics_page_and_in_health(
        app, api, push, layer, clock, tmp_path, protocol):
    _, _, receiver = push
    spawn = Spawn()
    service = started(app, layer, spawn)
    health = HealthService(app)
    try:
        assert listener_lines(app) == [{}, {}, {}]       # no listener yet
        part, answer = sources(health)
        assert part["level"] == "ok" and "listener" not in answer["summary"]

        spawn.short = lambda name: True                  # no thread can be had
        listener = made(api, receiver, protocol=protocol, **tls_fields(tmp_path, protocol))
        assert read(api, listener["id"])["status"] == "failed"
        assert listener_lines(app) == [{label(listener): 0}, {label(listener): 1},
                                       {label(listener): 0}]
        part, answer = sources(health)
        assert (part["level"], part["status"]) == ("warn", "degraded")
        assert part["summary"] == part["detail"] == (
            "1 waiting; %s and takes nothing in: \"edge\" (%s port 5514)"
            % (NOT_LISTENING, protocol))
        assert part["fix"].startswith("The syslog listener \"edge\": ")
        assert "could not start the thread" in part["fix"] and NO_THREAD in part["fix"]
        assert answer["level"] in ("warn", "fail") and NOT_LISTENING in answer["summary"]

        service.tick(clock.advance(listeners_module.RETRY_SECONDS))    # still none
        assert listener_lines(app)[:2] == [{label(listener): 0}, {label(listener): 2}]
        assert sources(health)[0]["level"] == "warn"

        spawn.short = None                               # threads can be had again
        service.tick(clock.advance(listeners_module.RETRY_SECONDS))
        assert read(api, listener["id"])["status"] == "listening"
        assert listener_lines(app) == [{label(listener): 1}, {label(listener): 2},
                                       {label(listener): 0}]
        part, answer = sources(health)
        assert (part["level"], part["summary"], part["fix"]) == ("ok", "1 waiting", None)
        assert "listener" not in answer["summary"]
        assert said_of_sources(answer) == ["warn", "ok"]  # when it began and when it ended
    finally:
        service.stop()


def test_a_listener_whose_thread_ended_is_not_listening_until_it_has_another_one(
        app, api, push, layer, clock):
    _, _, receiver = push
    spawn = Spawn()
    service = started(app, layer, spawn)
    health = HealthService(app)
    try:
        listener = made(api, receiver, protocol="tcp")
        name = label(listener)
        assert listener_lines(app) == [{name: 1}, {name: 0}, {name: 0}]
        spawn.made[-1].alive = False                     # it ended; nobody stopped it
        assert listener_lines(app)[0] == {name: 0}       # nobody reads the port now
        service.tick(clock.advance(5))
        assert listener_lines(app) == [{name: 1}, {name: 0}, {name: 1}]
        assert sources(health)[0]["level"] == "ok"

        spawn.made[-1].alive = False                     # it ended again,
        spawn.short = lambda name: True                  # and no other can be started
        service.tick(clock.advance(5))
        assert read(api, listener["id"])["status"] == "failed"
        assert listener_lines(app) == [{name: 0}, {name: 1}, {name: 1}]
        part, answer = sources(health)
        assert part["level"] == "warn" and NOT_LISTENING in answer["summary"]

        spawn.short = None
        service.tick(clock.advance(listeners_module.RETRY_SECONDS))
        assert listener_lines(app) == [{name: 1}, {name: 1}, {name: 1}]
        part, answer = sources(health)
        assert part["level"] == "ok" and "listener" not in answer["summary"]
    finally:
        service.stop()


def test_a_listener_that_failed_for_another_reason_is_said_with_that_reason(
        app, api, push, layer, clock):
    connection, _, receiver = push
    service = started(app, layer, Spawn())
    health = HealthService(app)
    try:
        listener = made(api, receiver)
        name = label(listener)
        service.stop()                                   # the server is restarted, and
        layer.fail[("udp", 5514)] = OSError(errno.EADDRINUSE, "Address already in use")
        service.start()                                  # another program has the port
        assert listener_lines(app)[:2] == [{name: 0}, {name: 1}]
        part, _ = sources(health)
        assert part["level"] == "warn" and "\"edge\" (udp port 5514)" in part["summary"]
        assert read(api, listener["id"])["status_reason"] in part["fix"]
        assert "5514" in part["fix"]

        del layer.fail[("udp", 5514)]
        service.tick(clock.advance(listeners_module.RETRY_SECONDS))
        assert listener_lines(app)[:2] == [{name: 1}, {name: 1}]
        assert sources(health)[0]["level"] == "ok"

        # Its connection is deleted: no source is left to speak, and the port is closed.
        assert api("DELETE", "/v1/connections/%s" % connection["id"],
                   {"name": connection["name"]}).status in (200, 204)
        service.tick(clock.advance(5))
        assert listener_lines(app)[:2] == [{name: 0}, {name: 2}]
        part, answer = sources(health)
        assert part["level"] == "warn"
        assert part["summary"].startswith("No sources are connected yet; " + NOT_LISTENING)
        assert "delete it" in part["fix"] and "Connect a source" not in part["fix"]
        assert NOT_LISTENING in answer["summary"]

        assert api("DELETE", "%s/%s" % (URL, listener["id"])).status in (200, 204)
        assert listener_lines(app) == [{}, {}, {}]       # gone with the listener
        part, answer = sources(health)
        assert part["level"] == "ok" and part["summary"] == "No sources are connected yet."
        assert "listener" not in answer["summary"]
    finally:
        service.stop()


def test_several_failed_listeners_are_counted_and_the_first_three_named(
        app, api, push, layer, clock):
    _, _, receiver = push
    spawn = Spawn()
    service = started(app, layer, spawn)
    try:
        fine = made(api, receiver, name="fine", port=6000)
        spawn.short = lambda name: True
        failed = [made(api, receiver, name="edge-%d" % number, port=5514 + number,
                       protocol="tcp" if number % 2 else "udp") for number in range(5)]
        listening, failures, _ = listener_lines(app)
        assert listening == dict({label(fine): 1}, **{label(item): 0 for item in failed})
        assert failures == dict({label(fine): 0}, **{label(item): 1 for item in failed})
        part = check_sources(app, clock())
        assert part["level"] == "warn"
        assert part["headline"] == "5 syslog listeners are not listening"
        assert part["summary"] == (
            "1 waiting; 5 syslog listeners are not listening and take nothing in: "
            "\"edge-0\" (udp port 5514), \"edge-1\" (tcp port 5515), "
            "\"edge-2\" (udp port 5516) and 2 more")
        assert part["fix"].startswith("The syslog listener \"edge-0\": ")

        spawn.short = None
        service.tick(clock.advance(listeners_module.RETRY_SECONDS))
        assert set(listener_lines(app)[0].values()) == {1}
        assert check_sources(app, clock())["level"] == "ok"
    finally:
        service.stop()


# -- the flusher --------------------------------------------------------------------------


def test_a_flusher_that_cannot_be_started_is_on_the_metrics_page_and_in_health(
        app, api, layer, clock, monkeypatch):
    service, listener = with_flusher(app, api, layer, monkeypatch)
    short = Shortage(monkeypatch)
    health = HealthService(app)
    try:
        assert flusher_lines(app) == [{}, {}, {}]        # not started: it runs none
        assert sources(health)[0]["level"] == "ok"

        service.start()                                  # the flusher cannot be started
        assert flusher_lines(app) == [{"": 0}, {"": 1}, {"": 0}]
        assert listener_lines(app)[0] == {label(listener): 1}   # the listener is fine
        part, answer = sources(health)
        assert (part["level"], part["status"]) == ("warn", "degraded")
        assert part["summary"] == (
            "1 waiting; the thread that stores the lines of the syslog listeners is not "
            "running (1 failed try to start it since the server started), so the lines "
            "are stored every 5 seconds until one runs")
        assert "asks for the thread" in part["fix"] and "buffer_full" in part["fix"]
        assert answer["level"] in ("warn", "fail")
        assert STORED_LATE in answer["summary"].lower()  # a sentence: it begins "Syslog"

        service.tick(clock.advance(service_module.FLUSHER_RETRY_SECONDS))   # still none
        assert flusher_lines(app) == [{"": 0}, {"": 2}, {"": 0}]
        assert "(2 failed tries to start it" in sources(health)[0]["summary"]

        short.on = False                                 # threads can be had again
        service.tick(clock.advance(service_module.FLUSHER_RETRY_SECONDS))
        assert flusher_lines(app) == [{"": 1}, {"": 2}, {"": 0}]
        part, answer = sources(health)
        assert (part["level"], part["summary"], part["fix"]) == ("ok", "1 waiting", None)
        assert "syslog" not in answer["summary"].lower()
        assert said_of_sources(answer) == ["warn", "ok"]
    finally:
        service.stop()
    assert flusher_lines(app) == [{}, {}, {}]            # stopped: none should run
    assert sources(health)[0]["level"] == "ok"


def test_a_flusher_that_ended_shows_until_another_one_runs(app, api, layer, clock,
                                                           monkeypatch):
    service, _ = with_flusher(app, api, layer, monkeypatch)
    health = HealthService(app)
    try:
        service.start()
        assert flusher_lines(app) == [{"": 1}, {"": 0}, {"": 0}]
        first = service._flusher
        service._stop.set()                              # the thread ends; nobody called stop
        first.join(30)
        assert not first.is_alive()
        assert flusher_lines(app) == [{"": 0}, {"": 0}, {"": 0}]
        part, answer = sources(health)
        assert part["level"] == "warn" and STORED_LATE in answer["summary"].lower()
        assert part["summary"] == (
            "1 waiting; the thread that stores the lines of the syslog listeners has "
            "ended, so the lines are stored every 5 seconds until one runs")

        service.tick(clock.advance(5))
        assert flusher_lines(app) == [{"": 1}, {"": 0}, {"": 1}]
        part, answer = sources(health)
        assert part["level"] == "ok" and "syslog" not in answer["summary"].lower()
    finally:
        service.stop()


# -- more than one process ----------------------------------------------------------------


def test_a_process_that_does_not_run_the_listeners_says_what_the_other_one_reported(
        app, api, push, intake, layer, clock, monkeypatch):
    """`intake` is the service of a process that serves the API only: it was never
    started. `worker` is the one of the process that does the background work, on the
    same data directory."""
    monkeypatch.setattr(service_module, "FLUSH_SECONDS", 0.01)
    _, _, receiver = push
    listener = made(api, receiver, protocol="tcp")
    spawn = Spawn()
    worker = IntakeService(app, layer=layer, spawn=spawn)
    short = Shortage(monkeypatch)
    try:
        assert intake.trouble() == [] and check_sources(app, clock())["level"] == "ok"

        spawn.short = lambda name: True
        worker.start()                                   # no listener and no flusher
        assert read(api, listener["id"])["status"] == "failed"
        assert [entry["headline"] for entry in intake.trouble()] == [NOT_LISTENING,
                                                                     STORED_LATE]
        part = check_sources(app, clock())
        assert part["level"] == "warn"
        assert part["headline"] == "%s, %s" % (NOT_LISTENING, STORED_LATE)
        assert "\"edge\" (tcp port 5514)" in part["summary"]
        assert "(1 failed try to start it" in part["summary"]
        assert "could not start the thread" in part["fix"]
        assert "asks for the thread" in part["fix"]
        # The metrics page is each process's own, and this one runs no listener.
        assert flusher_lines(app) + listener_lines(app) == [{}] * 6

        spawn.short, short.on = None, False              # threads can be had again
        worker.tick(clock.advance(listeners_module.RETRY_SECONDS))
        assert read(api, listener["id"])["status"] == "listening"
        assert intake.trouble() == [] and check_sources(app, clock())["level"] == "ok"
    finally:
        worker.stop()
    assert intake.trouble() == []                        # a stopped worker reports none


@pytest.mark.parametrize("flusher, said", [
    ({"wanted": True, "running": False, "not_started": 3, "restarts": 0}, "(3 failed tries"),
    ({"wanted": True, "running": False, "not_started": "many"}, "has ended"),
    ({"wanted": True, "running": False, "not_started": True}, "has ended"),
    ({"wanted": True, "running": False}, "has ended"),
    ({"wanted": True, "running": True, "not_started": 3}, None),
    ({"wanted": False, "running": False, "not_started": 3}, None),
    ({}, None), ("no thread", None), (None, None), ([1], None),
])
def test_what_the_other_process_wrote_about_its_flusher_is_read_with_care(
        app, intake, clock, flusher, said):
    path = os.path.join(app.data_dir, listeners_module.STATE_FILE)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"at": clock(), "listeners": {}, "flusher": flusher}, handle)
    found = intake.trouble()
    if said is None:
        assert found == []
    else:
        (entry,) = found
        assert entry["headline"] == STORED_LATE and said in entry["summary"]
    clock.advance(listeners_module.STATE_FRESH_SECONDS + 1)     # too old to go by
    assert intake.trouble() == []


# -- the sources check, with what the sources say themselves -----------------------------


ENTRY = {"headline": NOT_LISTENING,
         "summary": NOT_LISTENING + " and takes nothing in: \"edge\" (udp port 5514)",
         "fix": "The syslog listener \"edge\": its port is held by another program."}
LATE = {"headline": STORED_LATE, "summary": "the thread has ended", "fix": "It is asked for."}


class Sources(object):
    """The connections service, as far as the sources check asks it."""

    def __init__(self, *statuses):
        self.rows = [{"connection_id": "con_%d" % number, "name": "source %d" % number,
                      "source_type": "custom:json", "status": status,
                      "reason": "It is %s." % status}
                     for number, status in enumerate(statuses)]

    def health_all(self):
        return list(self.rows)


class Says(object):
    """The intake service, as far as the sources check asks it."""

    def __init__(self, *entries):
        self.entries = entries

    def trouble(self):
        if self.entries and isinstance(self.entries[0], BaseException):
            raise self.entries[0]
        return [dict(entry) for entry in self.entries]


def checked(app, connections, intake_service):
    app.services.pop("connections", None)
    app.services.pop("intake", None)
    if connections is not None:
        app.services["connections"] = connections
    if intake_service is not None:
        app.services["intake"] = intake_service
    return check_sources(app, app.now())


@pytest.mark.parametrize("statuses, level, headline, own_fix", [
    ((), "warn", NOT_LISTENING, False),                              # no source yet
    (("healthy",), "warn", NOT_LISTENING, False),
    (("healthy", "failing"), "warn", "1 source is failing, " + NOT_LISTENING, True),
    (("failing", "failing"), "fail", "2 sources are failing, " + NOT_LISTENING, True),
    (None, "warn", NOT_LISTENING, True),                             # no connections service
])
def test_the_sources_check_says_it_beside_what_the_sources_say(app, statuses, level,
                                                               headline, own_fix):
    connections = None if statuses is None else Sources(*statuses)
    alone = checked(app, connections, None)
    found = checked(app, connections, Says(ENTRY))
    assert (found["level"], found["headline"]) == (level, headline)
    assert found["status"] == {"warn": "degraded", "fail": "down"}[level]
    assert found["summary"] == found["detail"] == "%s; %s" % (
        alone["summary"].rstrip("."), ENTRY["summary"])
    if own_fix:                                          # its own trouble comes first
        assert found["fix"] == "%s %s" % (alone["fix"], ENTRY["fix"])
    else:
        assert found["fix"] == ENTRY["fix"]
    for key in ("id", "name", "path", "items", "total", "counts"):
        assert found[key] == alone[key]                  # nothing else is changed
    assert set(found) == set(alone)                      # and no key is added

    both = checked(app, connections, Says(ENTRY, LATE))
    assert both["summary"].endswith("%s; %s" % (ENTRY["summary"], LATE["summary"]))
    assert both["headline"].endswith("%s, %s" % (NOT_LISTENING, STORED_LATE))
    assert both["fix"].endswith("%s %s" % (ENTRY["fix"], LATE["fix"]))


@pytest.mark.parametrize("statuses", [(), ("healthy",), ("healthy", "failing"), None])
def test_an_intake_with_nothing_wrong_leaves_the_sources_check_as_it_was(app, statuses):
    connections = None if statuses is None else Sources(*statuses)
    alone = checked(app, connections, None)
    assert checked(app, connections, Says()) == alone
    assert checked(app, connections, object()) == alone  # a service that cannot say


def test_an_intake_that_cannot_say_what_is_wrong_is_not_taken_for_one_that_is_well(app):
    app.services["connections"] = Sources("healthy")
    app.services["intake"] = Says(RuntimeError("the listeners could not be read"))
    found = run_check("sources", check_sources, app, app.now())
    assert found["level"] == "unknown"
    assert "the listeners could not be read" in found["summary"]
    assert any("the sources check failed" in line for line in app.logs)


# -- nothing to show ----------------------------------------------------------------------


def test_a_server_without_listeners_or_without_the_service_shows_nothing_of_it(
        app, api, push, intake, clock):
    """`intake` was not started: this process runs no listener."""
    health = HealthService(app)
    for present in (True, False):
        if not present:
            app.services.pop("intake")
        assert flusher_lines(app) + listener_lines(app) == [{}] * 6
        part, answer = sources(health)
        assert (part["level"], part["summary"]) == ("ok", "1 waiting")
        assert "syslog" not in answer["summary"].lower()


def test_a_disabled_listener_is_neither_counted_nor_said(app, api, push, layer, clock):
    _, _, receiver = push
    service = started(app, layer, Spawn())
    try:
        listener = made(api, receiver, enabled=False)
        assert read(api, listener["id"])["status"] == "disabled"
        assert listener_lines(app) == [{}, {}, {}]
        assert service.trouble() == [] and check_sources(app, clock())["level"] == "ok"
    finally:
        service.stop()
