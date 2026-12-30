"""What the tests of the delivery journal share: a second process that is started and
killed, the destinations of the process that goes on, and that process's deliverer on
the metadata store the other one left.

Not a test. The child processes are digest_kill_child.py (it holds alerts and is killed),
journal_peer_child.py (it delivers, or accepts, next to this process) and
alert_kill_child.py (it raises an alert through the detection service and is killed).
"""

import json
import os
import signal
import subprocess
import sys
import time

import pytest

from trailgrep.detect import Deliverer, StoreDetectionStore
from trailgrep.sinks import Response
from trailgrep.store import Store

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(os.path.dirname(HERE)), "src")
CHILD = os.path.join(HERE, "digest_kill_child.py")
PEER = os.path.join(HERE, "journal_peer_child.py")
RAISER = os.path.join(HERE, "alert_kill_child.py")
# The clock and the window of the child that is killed.
T0 = 1797760800.0
WINDOW = 60
READY_SECONDS = 60
ALL = ["det_0000", "det_0001", "det_0002"]


def started(folder, *arguments, child=CHILD, ready="ready", **environment):
    """Start a child and wait until it says it is ready. Returns the process, running;
    whoever asked ends it with `ended`."""
    env = dict(os.environ, PYTHONPATH=SRC, PYTHONDONTWRITEBYTECODE="1")
    env.update(environment)
    process = subprocess.Popen([sys.executable, "-B", child, str(folder)] + list(arguments),
                               env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + READY_SECONDS
        while not os.path.exists(os.path.join(str(folder), ready)):
            if process.poll() is not None:
                pytest.fail("the child ended by itself (exit %s):\n%s" % (
                    process.returncode, process.stdout.read().decode("utf-8", "replace")))
            if time.monotonic() > deadline:
                pytest.fail("the child was not ready in %d seconds" % READY_SECONDS)
            time.sleep(0.02)
    except BaseException:
        ended(process)
        raise
    return process


def ended(process, how=signal.SIGKILL):
    """End a child with a signal (it is killed, unless told otherwise) and return its
    exit code. Nothing of it is left but its files."""
    if process.poll() is None:
        os.kill(process.pid, how)
    process.wait(30)
    process.stdout.close()
    return process.returncode


def killed(folder, *arguments, **options):
    """Run a child until it says it is ready, then kill it."""
    assert ended(started(folder, *arguments, **options)) == -signal.SIGKILL


def finished(folder, *arguments, **options):
    """Run a child that ends by itself. Returns what it printed."""
    env = dict(os.environ, PYTHONPATH=SRC, PYTHONDONTWRITEBYTECODE="1")
    env.update(options.pop("environment", {}))
    done = subprocess.run([sys.executable, "-B", options.pop("child", PEER), str(folder)]
                          + list(arguments), env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=READY_SECONDS)
    text = done.stdout.decode("utf-8", "replace")
    assert done.returncode == 0, text
    return text


def accepted(folder, name="sent.jsonl"):
    """What destinations accepted from a child, in the order it sent it."""
    path = os.path.join(str(folder), name)
    if not os.path.exists(path):
        return []
    with open(path) as lines:
        return [json.loads(line) for line in lines if line.strip()]


def ids(requests):
    """The ids of the alerts in a list of accepted requests, message by message."""
    out = []
    for request in requests:
        body = request["body"]
        out.append([item["detection_id"] for item in body["alerts"]] if "alerts" in body
                   else [body["detection_id"]])
    return out


def until(condition, seconds=20.0, what="it did not happen in time"):
    """Wait for something another thread or process does, with a deadline."""
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            pytest.fail(what)
        time.sleep(0.02)


class Destination(object):
    """The destinations of this process: records what arrives, answers from a queue."""

    #: Seconds a message is on its way, for tests in which two send at the same time.
    pause = 0.0

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def __call__(self, request):
        if self.pause:
            time.sleep(self.pause)
        self.requests.append({"url": request.url, "headers": dict(request.headers),
                              "body": json.loads(request.body.decode("utf-8"))})
        return Response(int(self.answers.pop(0) if self.answers else 200), {}, b"ok")

    def alerts(self, number=0):
        """The ids of the alerts in one message, in its order."""
        return ids(self.requests)[number]

    def sent(self):
        """The ids of every alert that arrived, message after message."""
        return [one for message in ids(self.requests) for one in message]


def sink(name, **options):
    out = {"id": "snk_" + name, "name": name, "type": "webhook",
           "config": {"url": "https://hooks.example.test/" + name}}
    out.update(options)
    return out


def alert(number, **changes):
    """The detection the children raise under this number."""
    out = {"detection_id": "det_%04d" % number, "rule_id": "rule-one", "rule_name": "Rule one",
           "severity": "medium", "title": "Rule one matched", "tags": ["test"], "count": 1,
           "_time": "2026-12-20T10:00:00.000Z", "alert_id": "alert_%d" % number}
    out.update(changes)
    return out


# The destination of a server of these tests, as it is stored.
ONE = {"name": "one", "type": "webhook", "config": {"url": "https://hooks.example.test/one"}}


def served(folder, now, transport=None, rules=(), destination=None):
    """A detection service on a data directory, as a server has it; it is not started,
    so nothing is sent before a test says so. Returns the app and the service. The
    directory gets the rules and the destination `one` when it does not have them
    yet. Without a folder everything is in memory."""
    from trailgrep.api.testing import FakeApp
    from trailgrep.detect import service as detect_service
    from trailgrep.detect.rules import storage_doc
    app = FakeApp(folder, now=now)
    for rule in rules:
        if app.store.find("rules", rule.id) is None:
            app.store.create("rules", storage_doc(rule), id=rule.id)
    if not app.store.list_all("sinks"):
        app.store.create("sinks", dict(destination or ONE))
    service = detect_service.DetectService(app, transport=transport,
                                           sleep=lambda seconds: None)
    app.services["detect"] = service
    return app, service


def key_rule():
    """The rule of the shared fixtures, sending to the destination `one`."""
    from detect_fixtures import spec_rule
    return spec_rule(sinks=["one"])


def system_alert(moment, connection="con_01"):
    """A detection the server raises about itself, in the shape the connections
    service hands over."""
    from trailgrep.detect.alerting import iso
    return {
        "_time": iso(moment), "_type": "trailgrep:detection",
        "detection_id": "sys-system.source.quiet-%s-%d" % (connection, int(moment)),
        "rule_id": "system.source.quiet", "rule_name": "Source went quiet",
        "severity": "medium", "status": "active",
        "window_start": iso(moment), "window_end": iso(moment),
        "tags": ["system", "system.source"], "group": {"connection_id": connection},
        "count": 1, "title": "Trail: no events for 2 hours.", "mode": "system",
        "fields": [{"label": "Connection", "value": "Trail"}], "samples": [],
    }


def key_made(service, clock, actor="alice"):
    """Let a service that runs since T0 see `actor` make a key for somebody else, and
    evaluate the window. Returns what the rule raised."""
    from detect_fixtures import key_event
    clock[0] = T0 + 700
    service.observe(key_event(650, actor=actor, _id="k-" + actor))
    return service.tick(T0 + 720)


def backtest_found(actor="alice"):
    """What a backtest of the key rule reports for one key that `actor` made. It is
    found by a second service that keeps nothing."""
    clock = [T0]
    _app, spare = served(None, lambda: clock[0], rules=[key_rule()])
    return {"detections": [dict(found) for found in key_made(spare, clock, actor)]}


class Restarted(object):
    """A deliverer of this process on the metadata store of a folder: the process that
    starts after a kill, or one that delivers next to another.

    clock: a one-element list with the time, shared by deliverers that are on one
    clock; destination: where its messages go, shared the same way. real: the time is
    the real one, as it is for a child process that works next to this one.
    """

    def __init__(self, folder, sinks, *answers, clock=None, destination=None, real=False,
                 **options):
        self.clock = clock if clock is not None else [T0 + 10]
        self.store = Store(os.path.join(str(folder), "meta.db"))
        self.detections = StoreDetectionStore(self.store)
        self.destination = destination if destination is not None else Destination(*answers)
        self.deliverer = Deliverer(self.detections, sinks, transport=self.destination,
                                   sleep=lambda seconds: None,
                                   now=time.time if real else (lambda: self.clock[0]),
                                   **options)

    def waiting(self, kind=None):
        """How many alerts are written down to be sent later, read from the database."""
        journal = getattr(self.deliverer, "journal", None)
        return journal.count(kind) if journal is not None else 0

    def statuses(self):
        return sorted(record["status"] for record in self.detections.list_deliveries())

    def close(self):
        self.store.close()


@pytest.fixture
def restart(tmp_path):
    opened = []

    def make(sinks, *answers, **options):
        opened.append(Restarted(options.pop("folder", tmp_path), sinks, *answers, **options))
        return opened[-1]

    yield make
    for one in opened:
        one.deliverer.stop(timeout=0)
        one.close()
