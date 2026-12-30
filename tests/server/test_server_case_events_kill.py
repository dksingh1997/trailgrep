"""A process that is killed loses no case event.

A change of a case writes its event to the outbox, a table of the metadata store, in
the transaction of the change. The scheduler's job used to hand the event to the
delivery queue in memory and acknowledge it there, so what was "handled" was only moved
out of the durable table: a kill before the send lost the event, and nothing said so.
Now an event is sent from the outbox and leaves it when its outcome is recorded, so it
is in the store at every moment until then.

Most tests start a real second process (case_events_kill_child.py), wait until it has
reached the moment the test is about, kill it with SIGKILL and then start a server on
the data folder it left. The rest "kill" a server of this process by leaving it as it
is and starting another one on its data folder.
"""

import collections
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time

import pytest
from server_testlib import Clock, make_app

from trailgrep.server import casenotify
from trailgrep.sinks.model import Response

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(os.path.dirname(HERE)), "src")
CHILD = os.path.join(HERE, "case_events_kill_child.py")
SERVICES = ("trailgrep.detect.service", "trailgrep.cases.service")
HOOK = "https://hooks.example.com/"
READY_SECONDS = 60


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
    """What destinations accepted from the process that was killed."""
    path = os.path.join(str(folder), "sent.jsonl")
    if not os.path.exists(path):
        return []
    with open(path) as lines:
        return [json.loads(line) for line in lines if line.strip()]


class Recorder(object):
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return Response(200, {}, b"ok")


def process(tmp_path, sinks=(), logs=None):
    """A server process on the data folder; `sinks` are made by the first one."""
    app = make_app(tmp_path, logs=logs, clock=Clock(), config={"scheduler": False},
                   service_modules=SERVICES)
    for name in ("detect", "cases"):
        if name not in app.services:
            pytest.skip("the app runs without the %s service here" % name)
    for name in sinks:
        app.store.create("sinks", {"name": name, "type": "webhook",
                                   "config": {"url": HOOK + name}}, actor="usr_test")
    sent = Recorder()
    deliverer = app.services["detect"].deliverer
    deliverer.transport = sent
    deliverer.sleep = lambda seconds: None
    return app, sent


def flush(app):
    """One round of the scheduler's job, then what the delivery thread would do."""
    moved = casenotify.drain(app)
    app.services["detect"].deliverer.drain()
    return moved


def per_sink(urls):
    return dict(collections.Counter(url.rsplit("/", 1)[-1] for url in urls))


def delivered(app):
    """How many delivery records say `delivered`, by sink."""
    return dict(collections.Counter(
        record["sink_name"] for record in app.services["detect"].detections.list_deliveries()
        if record["status"] == "delivered"))


@pytest.mark.parametrize("scenario, once", [
    ("waiting", ["first"]),                 # the change is committed, nothing looked at it
    ("sending", ["first"]),                 # on its way to the destination
    ("between", ["first", "second"]),       # the first destination has it, the second not
    ("unacknowledged", ["first"]),          # sent and recorded, still in the outbox
])
def test_a_killed_process_leaves_the_event_and_every_destination_gets_it_once(
        tmp_path, scenario, once):
    killed(tmp_path, scenario)
    before = [line["url"] for line in accepted(tmp_path)]
    app, sent = process(tmp_path)
    try:
        flush(app)
        flush(app)                                       # a second round sends nothing
        after = [request.url for request in sent.requests]
        assert per_sink(before + after) == {name: 1 for name in once}, (
            "the killed process had sent %r, the next one sent %r" % (before, after))
        assert casenotify.outbox(app).backlog("case_event") == 0
        assert delivered(app) == {name: 1 for name in once}
    finally:
        app.close()


def test_a_kill_between_the_send_and_its_record_repeats_the_message_with_its_key(tmp_path):
    killed(tmp_path, "unrecorded")
    before = accepted(tmp_path)
    assert [line["url"] for line in before] == [HOOK + "first"]
    app, sent = process(tmp_path)
    try:
        flush(app)
        flush(app)
        # Nothing says that the destination has it, so it is sent again: at least once.
        assert [request.url for request in sent.requests] == [HOOK + "first"]
        assert sent.requests[0].headers["Idempotency-Key"] == before[0]["key"]
        assert sent.requests[0].json()["name"] == before[0]["name"]
        assert casenotify.outbox(app).backlog("case_event") == 0
        assert delivered(app) == {"first": 1}
    finally:
        app.close()


def test_an_event_the_job_took_up_before_the_kill_reaches_the_destination_once(tmp_path):
    first, sent_first = process(tmp_path, sinks=("first",))
    first.services["cases"].create({"title": "Suspicious key use", "severity": "high"},
                                   actor="usr_root")
    assert casenotify.outbox(first).backlog("case_event") == 1
    assert casenotify.drain(first) == 1                  # the scheduler's job ran once
    # The process is killed here: what is in memory is gone, the data folder stays.
    again, sent_again = process(tmp_path)
    try:
        moved = flush(again)
        total = len(sent_first.requests) + len(sent_again.requests)
        assert total == 1, (
            "case.created reached the destination %d times: %d before the kill, %d after "
            "it; the next process took up %d event(s) and there are %d delivery records"
            % (total, len(sent_first.requests), len(sent_again.requests), moved,
               len(again.services["detect"].detections.list_deliveries())))
        assert delivered(again) == {"first": 1}
    finally:
        again.close()


class Full(object):
    """This thread's connection to the metadata store when the database has no room:
    nothing can be added to it; what is there can be changed and removed."""

    def __init__(self, store):
        self.store, self.real = store, store._conn()
        store._local.conn = self

    def execute(self, sql, *parameters):
        if sql.lstrip().upper().startswith("INSERT"):
            raise sqlite3.OperationalError("database or disk is full")
        return self.real.execute(sql, *parameters)

    def __getattr__(self, name):
        return getattr(self.real, name)


def test_a_database_without_room_when_the_job_runs_then_a_kill_loses_no_event(tmp_path):
    logs = []
    first, sent_first = process(tmp_path, sinks=("first",), logs=logs)
    first.services["cases"].create({"title": "Suspicious key use", "severity": "high"},
                                   actor="usr_root")
    Full(first.store)
    casenotify.drain(first)                              # the scheduler's job
    # The process is killed here, before its delivery thread did anything.
    again, sent_again = process(tmp_path)
    try:
        flush(again)
        total = len(sent_first.requests) + len(sent_again.requests)
        assert total == 1, (
            "case.created reached the destination %d times; the outbox holds %d event(s) "
            "and the first process logged %r"
            % (total, casenotify.outbox(again).backlog("case_event"), logs))
        assert casenotify.outbox(again).backlog("case_event") == 0
    finally:
        again.close()
