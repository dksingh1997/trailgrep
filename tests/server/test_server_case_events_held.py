"""A case event that a destination holds is in that destination's digest once.

A destination can collect what it gets for a digest, and a rate limit holds a message
back for a summary. The event is held first; the delivery record that says so is
written after it. A process that is killed between the two leaves the event in the
outbox, because nothing says where it got to, and the next process sends it again. It
was then held a second time, and the digest named the same case twice.

What is held is a row of the journal in the metadata store (`trailgrep.detect.held`),
and a sink holds an event once: the row that is there is the event.

The first tests start a real second process (case_events_held_child.py), wait until it
has held the event, kill it with SIGKILL and start a server on the data folder it left.
The rest "kill" a server of this process at the write of a delivery record and start
another one on its data folder.
"""

import json
import os
import signal
import subprocess
import sys
import time

import pytest
from server_testlib import Clock, make_app

from trailgrep.server import casenotify
from trailgrep.sinks.model import Response

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(os.path.dirname(HERE)), "src")
CHILD = os.path.join(HERE, "case_events_held_child.py")
SERVICES = ("trailgrep.detect.service", "trailgrep.cases.service")
HOOK = "https://hooks.example.test/"
READY_SECONDS = 60
HOUR = 3600
DIGEST = {"digest_seconds": HOUR}
FIRST, SECOND, THIRD = "Suspicious key use", "Password spraying", "A new administrator"


class Killed(BaseException):
    """Stands for the kill of a process, in a test that goes on in this one."""


def killed(folder, scenario):
    """Run the child until it says it is ready, then kill it. Nothing of it is left but
    its files."""
    env = dict(os.environ, PYTHONPATH=SRC, PYTHONDONTWRITEBYTECODE="1")
    child = subprocess.Popen([sys.executable, "-B", CHILD, str(folder), scenario], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + READY_SECONDS
        while not os.path.exists(os.path.join(str(folder), "ready")):
            if child.poll() is not None:
                pytest.fail("the child ended by itself (exit %s):\n%s" % (
                    child.returncode, child.stdout.read().decode("utf-8", "replace")))
            if time.monotonic() > deadline:
                pytest.fail("the child was not ready in %d seconds" % READY_SECONDS)
            time.sleep(0.02)
    finally:
        if child.poll() is None:
            os.kill(child.pid, signal.SIGKILL)
        child.wait(30)
        child.stdout.close()
    assert child.returncode == -signal.SIGKILL


def accepted(folder):
    """The messages the destination accepted from the process that was killed."""
    path = os.path.join(str(folder), "sent.jsonl")
    if not os.path.exists(path):
        return []
    with open(path) as lines:
        return [json.loads(line)["body"] for line in lines if line.strip()]


def server(tmp_path, clock, sinks=()):
    """A server process on the data folder, and the messages its destinations get.
    sinks: `(name, options)` of the ones to make; the first process makes them."""
    app = make_app(tmp_path, clock=clock, config={"scheduler": False},
                   service_modules=SERVICES)
    for name in ("detect", "cases"):
        if name not in app.services:
            pytest.skip("the app runs without the %s service here" % name)
    for name, options in sinks:
        app.store.create("sinks", dict({"name": name, "type": "webhook",
                                        "config": {"url": HOOK + name}}, **options),
                         actor="usr_test")
    got = []

    def transport(request):
        got.append((request.url.rsplit("/", 1)[-1], request.json()))
        return Response(200, {}, b"ok")

    deliverer = app.services["detect"].deliverer
    deliverer.transport = transport
    deliverer.sleep = lambda seconds: None
    return app, got


def opened(app, title):
    app.services["cases"].create({"title": title, "severity": "high"}, actor="usr_root")


def dies_at_record(app, number=1):
    """The process dies when it writes a delivery record: the `number`-th from now."""
    store = app.services["detect"].deliverer.store
    real, seen = store.record_delivery, [0]

    def record(found):
        seen[0] += 1
        if seen[0] == number:
            raise Killed()
        return real(found)

    store.record_delivery = record


def cases(body):
    """The cases one message tells of, by title: the message itself, or the ones a
    digest or a summary lists."""
    return [item["title"].split(": ", 1)[-1] for item in body.get("alerts") or [body]]


def statuses(app):
    return sorted(record["status"]
                  for record in app.services["detect"].detections.list_deliveries())


def waits(app):
    """How many rows the journal holds, by kind."""
    journal = app.services["detect"].deliverer.journal
    return {kind: journal.count(kind) for kind in ("queued", "digest", "summary")
            if journal.count(kind)}


def test_an_event_held_for_a_digest_at_the_kill_is_in_the_digest_once(tmp_path):
    killed(tmp_path, "digest")
    assert accepted(tmp_path) == []
    clock = Clock()
    app, got = server(tmp_path, clock)
    try:
        assert statuses(app) == ["queued"]           # the second event has no record
        assert casenotify.drain(app) == 1            # so it is taken up again
        assert casenotify.drain(app) == 0
        assert got == [] and waits(app) == {"digest": 2}
        assert statuses(app) == ["queued", "queued"]
        clock.advance(HOUR + 1)
        deliverer = app.services["detect"].deliverer
        deliverer.flush()
        (name, body), = got
        assert name == "first" and body["count"] == 2
        assert cases(body) == [FIRST, SECOND]
        assert deliverer.flush(force=True) == [] and len(got) == 1
        assert waits(app) == {} and casenotify.outbox(app).backlog("case_event") == 0
        assert statuses(app) == ["delivered", "queued", "queued"]
    finally:
        app.close()


def test_an_event_a_rate_limit_held_back_at_the_kill_is_in_the_summary_once(tmp_path):
    killed(tmp_path, "limited")
    assert [cases(body) for body in accepted(tmp_path)] == [[FIRST]]
    clock = Clock()
    app, got = server(tmp_path, clock)
    try:
        assert statuses(app) == ["delivered", "rate_limited"]
        # The deliverer of this process has not looked at the journal yet. The event
        # is not sent on its own all the same: it is held back already.
        assert casenotify.drain(app) == 1
        assert got == [] and waits(app) == {"summary": 2}
        assert statuses(app) == ["delivered", "rate_limited", "rate_limited"]
        clock.advance(61)
        deliverer = app.services["detect"].deliverer
        deliverer.flush()
        (name, body), = got
        assert name == "first" and body["suppressed_count"] == 2
        assert cases(body) == [SECOND, THIRD]
        assert deliverer.flush(force=True) == [] and len(got) == 1
        assert waits(app) == {} and casenotify.outbox(app).backlog("case_event") == 0
    finally:
        app.close()


def test_an_event_that_two_processes_held_and_did_not_record_is_held_once(tmp_path):
    clock = Clock()
    apps = []
    try:
        for number in range(2):                      # each dies at the record of the hold
            app, got = server(tmp_path, clock, [("first", DIGEST)] if not number else ())
            apps.append(app)
            if not number:
                opened(app, FIRST)
            dies_at_record(app)
            with pytest.raises(Killed):
                casenotify.drain(app)
            assert got == [] and waits(app) == {"digest": 1} and statuses(app) == []
        app, got = server(tmp_path, clock)
        apps.append(app)
        assert casenotify.drain(app) == 1
        assert waits(app) == {"digest": 1} and statuses(app) == ["queued"]
        clock.advance(HOUR + 1)
        app.services["detect"].deliverer.flush()
        (name, body), = got
        assert name == "first" and cases(body) == [FIRST]
        assert waits(app) == {} and casenotify.outbox(app).backlog("case_event") == 0
    finally:
        for app in apps:
            app.close()


@pytest.mark.parametrize("order, record, direct", [
    # The destination with the digest comes first: the kill is at its record, and the
    # other one has not been sent the event.
    ((("first", DIGEST), ("second", {})), 1, 1),
    # It comes second: the other one has the event and a record of it.
    ((("first", {}), ("second", DIGEST)), 2, 0),
])
def test_the_other_destination_of_an_event_that_was_held_gets_it_once(
        tmp_path, order, record, direct):
    held = [name for name, options in order if options][0]
    other = [name for name, options in order if not options][0]
    clock = Clock()
    first, got_first = server(tmp_path, clock, order)
    again = None
    try:
        opened(first, FIRST)
        dies_at_record(first, record)
        with pytest.raises(Killed):
            casenotify.drain(first)
        assert [name for name, _body in got_first] == [other] * (1 - direct)
        again, got = server(tmp_path, clock)
        assert casenotify.drain(again) == 1
        assert [name for name, _body in got] == [other] * direct
        assert waits(again) == {"digest": 1}
        clock.advance(HOUR + 1)
        again.services["detect"].deliverer.flush()
        both = got_first + got
        assert sorted(name for name, _body in both) == ["first", "second"]
        assert [cases(body) for name, body in both if name == held] == [[FIRST]]
        assert statuses(again) == ["delivered", "delivered", "queued"]
        assert waits(again) == {} and casenotify.outbox(again).backlog("case_event") == 0
    finally:
        first.close()
        if again is not None:
            again.close()
