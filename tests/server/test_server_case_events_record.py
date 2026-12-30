"""What the delivery log says of a case event is what happened to it, and without a
kill an event is sent once.

A case event waits in the outbox, a table of the metadata store, from the transaction
of the change. It used to be handed to the delivery queue in memory and acknowledged
there. A queue that had no room recorded the event as a failed delivery (`queue_full`)
and counted it as dropped, while the outbox kept it and offered it again: an event that
was only made to wait was on record as lost, once per round, and was then delivered.

The outbox is the queue now: an event is sent from it and leaves it when its outcome is
recorded. The tests are about the faults around that: the delivery queue is full, the
store refuses a write before or after the send, two runs meet, the run's time is over,
the process loses the worker lease. The real `cases` and `detect` services run in the
app; the transport is a recorder and nothing touches the network.
"""

import queue
import sqlite3

import pytest
from server_testlib import Clock, make_app

from trailgrep.server import casenotify
from trailgrep.sinks.model import Response
from trailgrep.store import Store
from trailgrep.store import outbox as outbox_module
from trailgrep.store.outbox import Outbox

SERVICES = ("trailgrep.detect.service", "trailgrep.cases.service")
HOOK = "https://hooks.example.com/"
FULL = "database or disk is full"


class Recorder(object):
    def __init__(self):
        self.requests = []
        self.before = None                  # called with each request before it is taken

    def __call__(self, request):
        if self.before is not None:
            self.before(request)
        self.requests.append(request)
        return Response(200, {}, b"ok")


def server(tmp_path, clock=None, logs=None, sinks=("secops-hook",), **options):
    app = make_app(tmp_path, logs=logs, clock=clock or Clock(), config={"scheduler": False},
                   service_modules=SERVICES)
    for name in ("detect", "cases"):
        if name not in app.services:
            pytest.skip("the app runs without the %s service here" % name)
    for name in sinks:
        record = {"name": name, "type": "webhook", "config": {"url": HOOK + name}}
        record.update(options)
        app.store.create("sinks", record, actor="usr_test")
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


def open_cases(app, count):
    return [app.services["cases"].create({"title": "Case %d" % number, "severity": "high"},
                                         actor="usr_root") for number in range(count)]


def names(sent):
    return sorted(request.json()["name"] for request in sent.requests)


def records(app):
    return app.services["detect"].detections.list_deliveries()


def backlog(app):
    return casenotify.outbox(app).backlog("case_event")


class Refusing(object):
    """This thread's connection to the metadata store, with some statements refused the
    way a full disk refuses them."""

    def __init__(self, store, refused):
        self.store, self.real, self.refused = store, store._conn(), refused
        store._local.conn = self

    def execute(self, sql, *parameters):
        if self.refused(sql.lstrip().upper()):
            raise sqlite3.OperationalError(FULL)
        return self.real.execute(sql, *parameters)

    def __getattr__(self, name):
        return getattr(self.real, name)

    def lift(self):
        self.store._local.conn = self.real


@pytest.fixture
def said():
    """What the server logged."""
    return []


@pytest.fixture
def running(tmp_path, said):
    app, sent = server(tmp_path, logs=said)
    yield app, sent
    app.close()


# ------------------------------------------------------------- the delivery queue is full


def test_an_event_that_waited_for_room_on_the_queue_is_not_recorded_as_dropped(running):
    app, sent = running
    deliverer = app.services["detect"].deliverer
    deliverer._queue = queue.Queue(maxsize=1)            # a queue with room for one
    open_cases(app, 3)
    for _round in range(4):                              # the scheduler, then the worker
        flush(app)
    assert len(sent.requests) == 3 and backlog(app) == 0
    failed = [record for record in records(app) if record["status"] == "failed"]
    assert not failed and deliverer.dropped == 0, (
        "all 3 case events were delivered, yet the delivery log holds %d failed records "
        "with the reason %r and the deliverer counts %d dropped"
        % (len(failed), sorted(set(record["reason"] for record in failed)),
           deliverer.dropped))
    assert sorted(record["status"] for record in records(app)) == ["delivered"] * 3


def test_a_queue_that_alerts_keep_full_does_not_hold_a_case_event_back(running):
    app, sent = running
    deliverer = app.services["detect"].deliverer
    deliverer._queue = queue.Queue(maxsize=1)
    assert deliverer.submit({"detection_id": "det_0001", "rule_id": "rule-one",
                             "rule_name": "Rule one", "severity": "low",
                             "_time": "2026-12-24T10:00:00.000Z"}, None, None)
    assert deliverer.pending == 1                        # and nothing takes it off
    open_cases(app, 3)
    for _round in range(3):
        casenotify.drain(app)
    assert names(sent) == ["Case 0", "Case 1", "Case 2"] and backlog(app) == 0
    assert [record["status"] for record in records(app)] == ["delivered"] * 3
    assert deliverer.dropped == 0 and deliverer.pending == 1


# ------------------------------------------------------- the store refuses a write


def test_an_acknowledgement_the_store_refuses_does_not_send_the_event_twice(running):
    app, sent = running
    open_cases(app, 2)
    box = casenotify.outbox(app)
    real, refusals = box.ack, []

    def refused(seqs):
        refusals.append(list(seqs))
        raise sqlite3.OperationalError(FULL)

    box.ack = refused
    for _round in range(3):                              # the job fails, round after round
        with pytest.raises(sqlite3.OperationalError):
            casenotify.drain(app)
        app.services["detect"].deliverer.drain()
    assert len(refusals) == 3 and backlog(app) == 2
    box.ack = real
    assert flush(app) == 2 and flush(app) == 0
    assert names(sent) == ["Case 0", "Case 1"] and backlog(app) == 0
    assert [record["status"] for record in records(app)] == ["delivered", "delivered"]


def test_nothing_is_sent_while_the_store_takes_no_write(running):
    app, sent = running
    open_cases(app, 2)
    fault = Refusing(app.store, lambda sql: sql.startswith(("INSERT", "UPDATE", "DELETE")))
    try:
        for _round in range(3):
            with pytest.raises(sqlite3.OperationalError):
                casenotify.drain(app)
            app.services["detect"].deliverer.drain()
    finally:
        fault.lift()
    assert sent.requests == [] and backlog(app) == 2     # neither sent nor lost
    assert flush(app) == 2
    assert names(sent) == ["Case 0", "Case 1"] and backlog(app) == 0
    assert [record["status"] for record in records(app)] == ["delivered", "delivered"]


def test_a_delivery_record_that_cannot_be_written_is_said_and_nothing_is_sent_twice(
        running, said):
    app, sent = running
    open_cases(app, 1)
    table = app.store._spec("deliveries").table.upper()
    fault = Refusing(app.store, lambda sql: sql.startswith("INSERT INTO %s" % table))
    try:
        assert flush(app) == 1
    finally:
        fault.lift()
    assert names(sent) == ["Case 0"] and backlog(app) == 0 and records(app) == []
    lines = [line for line in said if "could not be written to the delivery log" in line]
    assert len(lines) == 1 and "secops-hook" in lines[0] and FULL in lines[0]
    assert flush(app) == 0 and len(sent.requests) == 1


def test_a_store_that_cannot_say_what_was_recorded_sends_nothing_on_a_guess(running):
    app, sent = running
    open_cases(app, 1)
    box = casenotify.outbox(app)
    assert box.begin(box.take("case_event")[0]["seq"])   # a run before this one began it
    detections = app.services["detect"].detections
    real = detections.list_deliveries

    def unreadable(**filters):
        raise sqlite3.OperationalError("disk I/O error")

    detections.list_deliveries = unreadable
    with pytest.raises(sqlite3.OperationalError):
        casenotify.drain(app)
    assert sent.requests == [] and backlog(app) == 1
    detections.list_deliveries = real
    assert flush(app) == 1 and names(sent) == ["Case 0"]


# ------------------------------------------------------------------ runs and their limits


def test_a_run_that_meets_another_run_of_the_process_sends_nothing(running):
    app, sent = running
    open_cases(app, 2)
    met = []
    sent.before = lambda request: met.append(casenotify.drain(app))   # a second run, mid-send
    assert flush(app) == 2
    assert met == [0, 0] and names(sent) == ["Case 0", "Case 1"]
    assert [record["status"] for record in records(app)] == ["delivered", "delivered"]


def test_a_run_ends_when_its_time_is_over_and_the_next_one_goes_on(running, monkeypatch):
    app, sent = running
    open_cases(app, 3)
    ticks = [0.0]
    monkeypatch.setattr(casenotify, "_clock", lambda: ticks[0])
    monkeypatch.setattr(casenotify, "RUN_SECONDS", 60.0)

    def slow(request):                                   # every send takes 40 seconds
        ticks[0] += 40.0

    sent.before = slow
    assert casenotify.drain(app) == 2                    # 80 seconds: the time is over
    assert backlog(app) == 1
    assert casenotify.drain(app) == 1 and casenotify.drain(app) == 0
    assert names(sent) == ["Case 0", "Case 1", "Case 2"]


def test_a_run_whose_time_is_short_still_sends_one_event(running, monkeypatch):
    app, sent = running
    open_cases(app, 2)
    ticks = [0.0]
    monkeypatch.setattr(casenotify, "_clock", lambda: ticks[0])
    monkeypatch.setattr(casenotify, "RUN_SECONDS", 1.0)
    sent.before = lambda request: ticks.__setitem__(0, ticks[0] + 500.0)
    assert [casenotify.drain(app) for _run in range(3)] == [1, 1, 0]
    assert names(sent) == ["Case 0", "Case 1"]


@pytest.mark.parametrize("text, seconds", [
    (None, 60.0), ("", 60.0), ("5", 5.0), ("0.2", 1.0), ("-3", 1.0), ("100000", 900.0),
    ("soon", 60.0), ("nan", 60.0), ("inf", 900.0)])
def test_the_time_of_a_run_is_a_setting_kept_within_its_range(monkeypatch, text, seconds):
    if text is None:
        monkeypatch.delenv(casenotify.RUN_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(casenotify.RUN_VARIABLE, text)
    assert casenotify.RUN_VARIABLE == "TRAILGREP_CASE_EVENTS_RUN_SECONDS"
    assert casenotify._run_seconds() == seconds


def test_a_run_takes_no_more_events_than_it_was_given(running):
    app, sent = running
    open_cases(app, 5)
    assert casenotify.drain(app, batch=2, rounds=2) == 4 and backlog(app) == 1
    assert casenotify.drain(app, batch=1, rounds=1) == 1 and backlog(app) == 0
    assert casenotify.drain(app, batch=1, rounds=1) == 0
    assert names(sent) == ["Case %d" % number for number in range(5)]


def test_the_scheduler_shows_the_job_as_failing_and_sends_nothing_twice(tmp_path):
    clock = Clock()
    app, sent = server(tmp_path, clock)
    try:
        open_cases(app, 1)
        box = casenotify.outbox(app)
        real = box.ack

        def refused(seqs):
            raise sqlite3.OperationalError(FULL)

        box.ack = refused
        job = app.scheduler.job("housekeeping.cases")
        for failures in (1, 2):
            assert "housekeeping.cases" in app.scheduler.run_due()
            app.services["detect"].deliverer.drain()
            assert job.failures == failures and "OperationalError" in job.last_error
            clock.advance(5)
        box.ack = real
        assert "housekeeping.cases" in app.scheduler.run_due()
        app.services["detect"].deliverer.drain()
        assert job.failures == 2 and job.last_error is None
        assert names(sent) == ["Case 0"] and backlog(app) == 0
        assert [record["status"] for record in records(app)] == ["delivered"]
    finally:
        app.close()


def test_a_process_that_lost_the_worker_lease_stops_between_two_events(running):
    app, sent = running
    open_cases(app, 3)
    holding = [True]
    app.coordinator.may_run = lambda: holding[0]
    sent.before = lambda request: holding.__setitem__(0, False)      # lost during the send
    assert casenotify.drain(app) == 1 and backlog(app) == 2
    assert casenotify.drain(app) == 0 and len(sent.requests) == 1    # a standby sends nothing
    sent.before, holding[0] = None, True
    assert casenotify.drain(app) == 2
    assert names(sent) == ["Case 0", "Case 1", "Case 2"]


def test_a_standby_sends_nothing_and_the_holder_sends_each_event_once(tmp_path):
    clock = Clock()
    worker, sent = server(tmp_path, clock)
    standby = make_app(tmp_path, clock=clock, config={"scheduler": False},
                       service_modules=SERVICES)
    idle = Recorder()
    standby.services["detect"].deliverer.transport = idle
    try:
        worker.start()
        standby.start()
        worker.services["detect"].deliverer.stop()       # the test sends, not a thread
        open_cases(standby, 2)                           # the change is made on the standby
        assert casenotify.drain(standby) == 0 and idle.requests == []
        assert backlog(worker) == 2
        assert flush(worker) == 2 and flush(worker) == 0
        assert casenotify.drain(standby) == 0 and idle.requests == []
        assert names(sent) == ["Case 0", "Case 1"] and backlog(standby) == 0
    finally:
        standby.close()
        worker.close()


def test_a_case_changed_through_the_api_is_told_once_for_each_event(tmp_path):
    from trailgrep.api.testing import call
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App
    app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=Clock(), env={},
              log=lambda message: None)                 # every service, every route
    try:
        for name in ("detect", "cases"):
            if name not in app.services:
                pytest.skip("the app runs without the %s service here" % name)
        app.store.create("sinks", {"name": "secops-hook", "type": "webhook",
                                   "config": {"url": HOOK + "secops-hook"}}, actor="usr_test")
        sent = Recorder()
        deliverer = app.services["detect"].deliverer
        deliverer.transport = sent
        deliverer.sleep = lambda seconds: None
        made = call(app, app.router, "POST", "/v1/cases", {"title": "Key", "severity": "high"})
        assert made.status == 201, made.json_body()
        changed = call(app, app.router, "PATCH", "/v1/cases/%s" % made.json_body()["id"],
                       {"status": "in_progress"})
        assert changed.status == 200, changed.json_body()
        assert sent.requests == []                       # nothing leaves in the request
        assert flush(app) == 2 and flush(app) == 0
        assert [request.headers["X-Trailgrep-Event"] for request in sent.requests] == [
            "case.created", "case.status_changed"]
        assert backlog(app) == 0
    finally:
        app.close()


# ---------------------------------------------------------------------- other outcomes


def test_an_event_held_for_a_digest_leaves_the_outbox_and_goes_out_with_the_digest(tmp_path):
    clock = Clock()
    app, sent = server(tmp_path, clock, digest_seconds=300)
    try:
        open_cases(app, 1)
        assert flush(app) == 1 and sent.requests == [] and backlog(app) == 0
        assert [record["status"] for record in records(app)] == ["queued"]
        assert flush(app) == 0                           # held once, not once per round
        clock.advance(301)
        app.services["detect"].deliverer.flush()
        assert names(sent) == ["Case 0"]
        assert sorted(record["status"] for record in records(app)) == ["delivered", "queued"]
    finally:
        app.close()


def test_without_a_sink_an_event_is_acknowledged_without_a_message(tmp_path):
    app, sent = server(tmp_path, sinks=())
    try:
        open_cases(app, 2)
        assert flush(app) == 2 and backlog(app) == 0
        assert sent.requests == [] and records(app) == []
    finally:
        app.close()


def test_an_event_that_cannot_be_read_is_said_and_does_not_stop_the_ones_after_it(
        running, said):
    app, sent = running
    casenotify.outbox(app).add("case_event", {"event": "case.renamed", "case_id": "case_1"})
    open_cases(app, 1)
    assert flush(app) == 1 and backlog(app) == 0         # one was sent, none is left
    assert names(sent) == ["Case 0"]
    assert len([line for line in said if "a case event was dropped" in line]) == 1


def test_a_change_whose_event_cannot_be_written_is_not_made(running, said):
    """The change and its event are written together or not at all: a case that
    cannot be told about is not opened, and whoever asked gets the error."""
    app, sent = running
    box = casenotify.outbox(app)
    real = box.add

    def refused(topic, body, now=None):
        raise sqlite3.OperationalError(FULL)

    box.add = refused
    try:
        with pytest.raises(sqlite3.OperationalError):
            open_cases(app, 1)
    finally:
        box.add = real
    assert app.store.count("cases") == 0                  # the change was not made
    assert app.store.change_hook_errors == 1 and backlog(app) == 0
    lines = [line for line in said if "was refused" in line]
    assert len(lines) == 1 and "case_" in lines[0] and FULL in lines[0]
    assert flush(app) == 0 and sent.requests == []
    open_cases(app, 1)                                    # the outbox takes writes again
    assert flush(app) == 1 and names(sent) == ["Case 0"]


def test_events_the_outbox_removes_because_too_many_wait_are_said(tmp_path, monkeypatch):
    logs = []
    app = make_app(tmp_path, logs=logs, config={"scheduler": False},
                   service_modules=("trailgrep.cases.service",))      # nobody sends
    try:
        monkeypatch.setattr(outbox_module, "MAX_ROWS", 2)
        box = casenotify.outbox(app)
        open_cases(app, 1)
        for number in range(99):
            box.add("case_event", {"event": "case.created", "case_id": "case_%d" % number})
        assert box.backlog("case_event") == 100 and box.trimmed == 0
        open_cases(app, 1)                               # the outbox looks at its size
        assert box.backlog("case_event") == 2 and box.trimmed == 99
        lines = [line for line in logs if "removed from the outbox unsent" in line]
        assert len(lines) == 1 and lines[0].startswith("99 case event(s)")
        assert "more than 2 waited" in lines[0]
    finally:
        app.close()


# ----------------------------------------------------------------------------- the outbox


def test_begin_notes_the_first_start_and_says_when_the_message_is_gone(tmp_path):
    store = Store(str(tmp_path / "trailgrep.db"), secret_key="k" * 32)
    try:
        box = Outbox(store)
        first = box.add("t", {"n": 1}, now=10.0)
        second = box.add("t", {"n": 2}, now=11.0)
        assert [row["started"] for row in box.take("t")] == [None, None]
        assert box.begin(first, now=20.0) and box.begin(first, now=30.0)
        assert [(row["seq"], row["started"]) for row in box.take("t")] == [
            (first, 20.0), (second, None)]
        assert box.ack([first]) == 1
        assert box.begin(first, now=40.0) is False       # acknowledged: nothing to do
        assert [(row["seq"], row["started"]) for row in box.take("t")] == [(second, None)]
    finally:
        store.close()


def test_an_outbox_made_before_the_start_was_noted_is_taken_over(tmp_path):
    store = Store(str(tmp_path / "trailgrep.db"), secret_key="k" * 32)
    try:
        with store.transaction() as conn:                # the table as it was first made
            conn.execute("CREATE TABLE server_outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, "
                         "topic TEXT NOT NULL, body TEXT NOT NULL, at REAL NOT NULL)")
            conn.execute("INSERT INTO server_outbox (topic, body, at) VALUES (?, ?, ?)",
                         ("t", '{"n":1}', 5.0))
        box = Outbox(store)
        rows = box.take("t")
        assert [(row["body"], row["at"], row["started"]) for row in rows] == [
            ({"n": 1}, 5.0, None)]
        assert box.begin(rows[0]["seq"], now=6.0)
        assert box.take("t")[0]["started"] == 6.0
        assert box.add("t", {"n": 2}) > rows[0]["seq"] and box.backlog("t") == 2
        assert box.ack([rows[0]["seq"]]) == 1 and box.backlog("t") == 1
    finally:
        store.close()


def test_what_is_noted_inside_a_change_that_is_undone_is_undone_with_it(tmp_path):
    store = Store(str(tmp_path / "trailgrep.db"), secret_key="k" * 32)
    try:
        box = Outbox(store)
        seq = box.add("t", {"n": 1})
        with pytest.raises(RuntimeError):
            with store.transaction():
                assert box.begin(seq, now=7.0)
                raise RuntimeError("a later step failed")
        assert box.take("t")[0]["started"] is None
    finally:
        store.close()
