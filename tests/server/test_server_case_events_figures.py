"""The figures of the case events: what waits to be sent, and what became of the rest.

A case event waits in the outbox, a table of the metadata store, until its outcome is
recorded, and is sent from there. It never is on the delivery queue of the detect
service, so the figures of that queue (`delivery.pending`, `delivery.sent`) say nothing
of it, and nothing told an operator that case events piled up.

The outbox has figures of its own: how many events wait, on how many of them a delivery
began and is not acknowledged, how long the oldest has waited, how many were sent, how
many failed, how many were removed beyond the limit of the outbox. They are in
`GET /v1/status` (`case_events`), on the metrics page (`trailgrep_case_events_*`) and
in the summary of the detect service, and health says so when the oldest event has
waited longer than a bound, which is a setting.

A figure is read here the way an operator reads it: from `GET /v1/status` and from the
text of `GET /metrics`, and the two must say the same. Every request goes through
`App.handle`; the transport is a stand-in and nothing touches the network.
"""

import re
import sqlite3

import pytest
from server_testlib import ADMIN, Client, Clock, make_app

from trailgrep.server import casenotify, selfmetrics
from trailgrep.sinks.model import Response
from trailgrep.store import BusyError, Store
from trailgrep.store import outbox as outbox_module
from trailgrep.store.outbox import Outbox

SERVICES = ("trailgrep.detect.service", "trailgrep.cases.service", "trailgrep.health.service")
ROUTES = ("core", "auth", "admin", "health")
HOOK = "https://hooks.example.com/"
FULL = "database or disk is full"
#: The metrics page keeps what it read from the store for this long.
STEP = selfmetrics.CACHE_SECONDS
#: Each figure and its name on the metrics page.
METRICS = {"waiting": "trailgrep_case_events_waiting",
           "begun": "trailgrep_case_events_begun",
           "oldest_seconds": "trailgrep_case_events_oldest_seconds",
           "sent": "trailgrep_case_events_sent_total",
           "failed": "trailgrep_case_events_failed_total",
           "removed": "trailgrep_case_events_removed_total"}
#: What is shown while nothing has happened.
NOTHING = {"waiting": 0, "begun": 0, "oldest_seconds": 0.0, "late": False,
           "sent": 0, "failed": 0, "removed": 0}


class Destinations(object):
    """The transport. A destination whose name is in `down` answers 503."""

    def __init__(self):
        self.requests = []
        self.down = set()
        self.before = None                  # called with each request before it is taken

    def __call__(self, request):
        if self.before is not None:
            self.before(request)
        self.requests.append(request)
        if request.url[len(HOOK):] in self.down:
            return Response(503, {}, b"down")
        return Response(200, {}, b"ok")


def server(tmp_path, clock, logs=None, sinks=("secops-hook",), **options):
    app = make_app(tmp_path, logs=logs, clock=clock, config={"scheduler": False},
                   service_modules=SERVICES, route_modules=ROUTES)
    for name in ("detect", "cases", "health"):
        if name not in app.services:
            pytest.skip("the app runs without the %s service here" % name)
    for name in sinks:
        if app.store.get_by_unique("sinks", name) is None:
            record = {"name": name, "type": "webhook", "config": {"url": HOOK + name}}
            record.update(options)
            app.store.create("sinks", record, actor="usr_test")
    sent = Destinations()
    deliverer = app.services["detect"].deliverer
    deliverer.transport = sent
    deliverer.sleep = lambda seconds: None
    return app, sent


def open_cases(app, count):
    return [app.services["cases"].create({"title": "Case %d" % number, "severity": "high"},
                                         actor="usr_root") for number in range(count)]


def records(app):
    return app.services["detect"].detections.list_deliveries()


def status(client):
    answer = client.get("/v1/status")
    assert answer.status == 200, answer.data()
    return answer.json_body()


def page(client):
    """The text of the metrics page."""
    answer = client.get("/metrics")
    assert answer.status == 200, answer.data()
    return answer.data().decode("utf-8")


def on_page(text):
    """The figures of the case events on the metrics page: `{figure: value}`."""
    found = {}
    for figure, name in METRICS.items():
        match = re.search(r"^%s (\S+)$" % re.escape(name), text, re.MULTILINE)
        assert match, "%s is not on the metrics page" % name
        found[figure] = float(match.group(1))
    return found


def shown(client, clock=None):
    """What `GET /v1/status` says of the case events, once the metrics page was seen to
    say the same. The page keeps a reading for `STEP` seconds, so with a clock the time
    goes on by that much first: what waits is that much older in what is returned."""
    if clock is not None:
        clock.advance(STEP)
    figures = status(client)["case_events"]
    assert on_page(page(client)) == {name: float(figures[name]) for name in METRICS}
    return figures


class Running(object):
    def __init__(self, tmp_path, **options):
        self.clock = Clock()
        self.said = []                      # what the server logged
        self.app, self.sent = server(tmp_path, self.clock, logs=self.said, **options)
        self.client = Client(self.app)
        assert self.client.setup().status == 201

    def shown(self):
        return shown(self.client, self.clock)

    def drain(self):
        return casenotify.drain(self.app)

    def refuse_acknowledgements(self):
        """The store refuses to take an event out of the outbox, as a full disk does.
        Returns what puts that right again."""
        box = casenotify.outbox(self.app)
        real = box.ack

        def refused(seqs):
            raise sqlite3.OperationalError(FULL)

        box.ack = refused
        return lambda: setattr(box, "ack", real)


@pytest.fixture
def running(tmp_path):
    made = Running(tmp_path)
    yield made
    made.app.close()


# -------------------------------------------------------------- what waits, and how long


def test_before_anything_happened_every_figure_is_shown_as_nothing(running):
    assert running.shown() == NOTHING
    text = page(running.client)
    for figure, name in METRICS.items():
        kind = "counter" if name.endswith("_total") else "gauge"
        assert "# TYPE %s %s\n" % (name, kind) in text, figure
        assert "# HELP %s " % name in text, figure
    assert "case_events" not in status(running.client)["reasons"]


def test_events_that_wait_are_counted_with_the_age_of_the_oldest(running):
    open_cases(running.app, 1)
    running.clock.advance(40)
    open_cases(running.app, 2)
    assert running.shown() == dict(NOTHING, waiting=3, oldest_seconds=40 + STEP)
    assert running.shown() == dict(NOTHING, waiting=3, oldest_seconds=40 + 2 * STEP)
    assert running.drain() == 3
    assert running.shown() == dict(NOTHING, sent=3)
    assert len(running.sent.requests) == 3


def test_the_delivery_queue_of_alerts_does_not_count_them_and_says_where_they_are(running):
    open_cases(running.app, 2)
    assert running.drain() == 2
    open_cases(running.app, 1)
    delivery = running.app.services["detect"].status()["delivery"]
    assert (delivery["pending"], delivery["sent"], delivery["dropped"]) == (0, 0, 0)
    assert delivery["case_events"] == dict(NOTHING, waiting=1, sent=2)
    assert delivery["case_events"] == status(running.client)["case_events"]


# ------------------------------------------------- begun and not acknowledged


def test_the_event_that_is_being_sent_has_begun_and_is_not_acknowledged(running):
    open_cases(running.app, 2)
    seen = []
    running.sent.before = lambda request: seen.append(status(running.client)["case_events"])
    assert running.drain() == 2
    running.sent.before = None
    assert [(found["waiting"], found["begun"], found["sent"]) for found in seen] == [
        (2, 1, 0), (1, 1, 1)]
    assert running.shown() == dict(NOTHING, sent=2)


def test_an_event_that_was_sent_and_not_acknowledged_stays_begun_and_is_counted_once(running):
    open_cases(running.app, 2)
    put_right = running.refuse_acknowledgements()
    for _round in range(3):                              # the job fails, round after round
        with pytest.raises(sqlite3.OperationalError):
            running.drain()
    assert running.shown() == dict(NOTHING, waiting=2, begun=1, sent=1, oldest_seconds=STEP)
    put_right()
    assert running.drain() == 2
    assert running.shown() == dict(NOTHING, sent=2)
    assert len(running.sent.requests) == 2


def test_an_event_a_run_left_behind_is_begun_until_the_next_run_takes_it(running):
    open_cases(running.app, 2)

    class Killed(BaseException):
        """Stands for the end of the process in the middle of a send."""

    def kill(request):
        raise Killed()

    running.sent.before = kill
    with pytest.raises(Killed):
        running.drain()
    running.sent.before = None
    running.app._case_work = None                        # what a process remembers is gone
    assert running.shown() == dict(NOTHING, waiting=2, begun=1, oldest_seconds=STEP)
    assert running.drain() == 2
    assert running.shown() == dict(NOTHING, sent=2)


# ------------------------------------------------------------------------ sent and failed


def test_an_event_a_destination_did_not_get_is_counted_as_failed_not_as_sent(tmp_path):
    running = Running(tmp_path, sinks=("secops-hook", "pager"))
    try:
        running.sent.down.add("pager")
        open_cases(running.app, 8)
        assert running.drain() == 8
        said = sorted(set(record["status"] for record in records(running.app)
                          if record["sink_name"] == "pager"))
        assert said == ["circuit_open", "failed"]        # it rests after it failed five times
        assert sorted(set(record["status"] for record in records(running.app)
                          if record["sink_name"] == "secops-hook")) == ["delivered"]
        assert running.shown() == dict(NOTHING, failed=8)
        running.sent.down.clear()
        running.clock.advance(61)                        # the destination has rested
        open_cases(running.app, 2)
        assert running.drain() == 2
        assert running.shown() == dict(NOTHING, failed=8, sent=2)
    finally:
        running.app.close()


def test_an_event_no_message_can_be_made_of_is_counted_as_failed_when_it_has_left(running):
    box = casenotify.outbox(running.app)
    box.add("case_event", {"event": "case.renamed", "case_id": "case_1"})
    open_cases(running.app, 1)
    put_right = running.refuse_acknowledgements()
    for _round in range(2):
        with pytest.raises(sqlite3.OperationalError):
            running.drain()
    assert running.shown() == dict(NOTHING, waiting=2, oldest_seconds=STEP)
    put_right()
    assert running.drain() == 1
    assert running.shown() == dict(NOTHING, sent=1, failed=1)
    assert len([line for line in running.said if "a case event was dropped" in line]) == 3


@pytest.mark.parametrize("options, sinks, outcome", [
    ({"digest_seconds": 300}, ("secops-hook",), ["queued"]),     # held for the digest
    ({"enabled": False}, ("secops-hook",), ["skipped"]),         # a destination that is off
    ({}, (), []),                                                # nobody to tell
])
def test_an_event_no_destination_failed_on_is_counted_as_sent(tmp_path, options, sinks, outcome):
    running = Running(tmp_path, sinks=sinks, **options)
    try:
        open_cases(running.app, 1)
        assert running.drain() == 1 and running.sent.requests == []
        assert [record["status"] for record in records(running.app)] == outcome
        assert running.shown() == dict(NOTHING, sent=1)
    finally:
        running.app.close()


# --------------------------------------------------------------- removed beyond the limit


def test_events_removed_beyond_the_limit_are_counted_and_the_count_outlives_the_process(
        tmp_path, monkeypatch):
    monkeypatch.setattr(outbox_module, "MAX_ROWS", 2)
    running = Running(tmp_path)
    try:
        box = casenotify.outbox(running.app)
        open_cases(running.app, 1)
        for number in range(99):
            box.add("case_event", {"event": "case.created", "case_id": "case_%d" % number})
        assert running.shown() == dict(NOTHING, waiting=100, oldest_seconds=STEP)
        open_cases(running.app, 1)                       # the outbox looks at its size
        assert running.shown() == dict(NOTHING, waiting=2, removed=99, oldest_seconds=2 * STEP)
    finally:
        running.app.close()
    again, _sent = server(tmp_path, running.clock)       # the server was started again
    try:
        client = Client(again)
        assert client.login(ADMIN).status == 200
        assert shown(client) == dict(NOTHING, waiting=2, removed=99, oldest_seconds=2 * STEP)
    finally:
        again.close()


def test_a_change_that_is_undone_gives_back_what_it_removed_and_counts_nothing(
        tmp_path, monkeypatch):
    monkeypatch.setattr(outbox_module, "MAX_ROWS", 2)
    running = Running(tmp_path)
    try:
        box = casenotify.outbox(running.app)
        for number in range(100):
            box.add("case_event", {"event": "case.created", "case_id": "case_%d" % number})
        with pytest.raises(RuntimeError):
            with running.app.store.transaction():
                open_cases(running.app, 1)               # the 101st: it removes 99 ...
                assert box.figures("case_event")["removed"] == 99
                raise RuntimeError("a later step of the change failed")
        assert running.shown() == dict(NOTHING, waiting=100, oldest_seconds=STEP)   # ... not
    finally:
        running.app.close()


# ----------------------------------------------------------------- more than one process


def test_every_process_shows_what_waits_and_only_the_one_that_sends_counts_what_it_sent(
        tmp_path):
    clock = Clock()
    worker, sent = server(tmp_path, clock)
    standby, idle = server(tmp_path, clock)
    try:
        worker.start()
        standby.start()
        worker.services["detect"].deliverer.stop()       # the test sends, not a thread
        asked = Client(worker), Client(standby)
        assert asked[0].setup().status == 201 and asked[1].login(ADMIN).status == 200
        open_cases(standby, 2)                           # the change is made on the standby
        for client in asked:
            assert status(client)["case_events"] == dict(NOTHING, waiting=2)
        assert casenotify.drain(standby) == 0 and casenotify.drain(worker) == 2
        assert shown(asked[0]) == dict(NOTHING, sent=2)
        assert shown(asked[1]) == NOTHING
        assert len(sent.requests) == 2 and idle.requests == []
    finally:
        standby.close()
        worker.close()


# ------------------------------------------------------------------------------- health


def sinks_part(client):
    answer = client.get("/v1/health/sinks?refresh=true")
    assert answer.status == 200, answer.data()
    return answer.json_body()


def test_health_says_when_the_oldest_event_has_waited_too_long(running):
    client = running.client
    assert casenotify.LATE_SECONDS == 900.0              # the default: fifteen minutes
    open_cases(running.app, 2)
    running.clock.advance(900)                           # as long as it may, and no longer
    part = sinks_part(client)
    assert part["level"] == "ok" and part["summary"] == "1 with nothing to deliver"
    assert part["case_events"] == dict(NOTHING, waiting=2, oldest_seconds=900.0)
    running.clock.advance(1)
    words = "2 case messages wait to be sent, the oldest for 15 minutes"
    whole = client.get("/v1/health?refresh=true").json_body()
    assert whole["level"] in ("warn", "fail") and words in whole["summary"]
    brief = [part for part in whole["components"] if part["id"] == "sinks"][0]
    assert (brief["level"], brief["status"]) == ("warn", "degraded")
    assert brief["summary"] == "1 with nothing to deliver; " + words
    assert "housekeeping.cases" in brief["fix"] and "GET /v1/status" in brief["fix"]
    part = sinks_part(client)
    assert part["case_events"] == dict(NOTHING, waiting=2, oldest_seconds=901.0, late=True)
    assert status(client)["case_events"]["late"] is True

    assert running.drain() == 2                          # they are sent: it is over
    part = sinks_part(client)
    assert part["level"] == "ok" and part["summary"] == "1 delivering" and part["fix"] is None
    assert part["case_events"] == dict(NOTHING, sent=2)
    history = client.get("/v1/health/history?part=sinks").json_body()["items"]
    assert [(entry["level"], entry["previous"]) for entry in history] == [
        ("ok", "warn"), ("warn", "ok")]
    assert words in history[1]["summary"]


def test_events_that_are_late_are_said_beside_a_destination_that_fails(tmp_path):
    running = Running(tmp_path, sinks=("secops-hook", "pager"))
    try:
        running.sent.down.add("pager")
        open_cases(running.app, 1)
        assert running.drain() == 1
        open_cases(running.app, 1)
        running.clock.advance(901)
        part = sinks_part(running.client)
        assert part["level"] == "warn"
        assert part["summary"] == ("1 delivering, 1 failing; 1 case message waits to be "
                                   "sent, the oldest for 15 minutes")
        assert part["fix"].startswith("Fix the destination \"pager\": ")
        assert part["fix"].endswith(". Case messages are sent by the process that does the "
                                    "background work, in its job housekeeping.cases. See "
                                    "that this process runs, and read the last error of "
                                    "the job in GET /v1/status and in the server log.")
        whole = running.client.get("/v1/health").json_body()
        assert ("1 alert destination is failing, 1 case message waits to be sent, the "
                "oldest for 15 minutes") in whole["summary"]
    finally:
        running.app.close()


def test_how_long_an_event_may_wait_is_the_setting(running, monkeypatch):
    monkeypatch.setattr(casenotify, "LATE_SECONDS", 120.0)
    open_cases(running.app, 1)
    running.clock.advance(120)
    assert sinks_part(running.client)["level"] == "ok"
    assert status(running.client)["case_events"]["late"] is False
    running.clock.advance(0.5)
    part = sinks_part(running.client)
    assert part["level"] == "warn"
    assert part["summary"].endswith("; 1 case message waits to be sent, the oldest for "
                                    "2 minutes")
    assert status(running.client)["case_events"] == dict(
        NOTHING, waiting=1, oldest_seconds=120.5, late=True)


@pytest.mark.parametrize("text, seconds", [
    (None, 900.0), ("", 900.0), ("120", 120.0), (" 300.5 ", 300.5), ("30", 30.0),
    ("29", 30.0), ("0", 30.0), ("-5", 30.0), ("86400", 86400.0), ("86401", 86400.0),
    ("1e9", 86400.0), ("inf", 86400.0), ("nan", 900.0), ("soon", 900.0)])
def test_the_bound_is_a_setting_kept_within_its_range(monkeypatch, text, seconds):
    if text is None:
        monkeypatch.delenv(casenotify.LATE_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(casenotify.LATE_VARIABLE, text)
    assert casenotify.LATE_VARIABLE == "TRAILGREP_CASE_EVENTS_LATE_SECONDS"
    assert casenotify._late_seconds() == seconds


# ----------------------------------------------------- figures that cannot be read


def test_status_answers_and_says_so_when_the_figures_cannot_be_read(running):
    box = casenotify.outbox(running.app)

    def unreadable(topic):
        raise sqlite3.OperationalError("database disk image is malformed")

    box.figures = unreadable
    answer = status(running.client)
    assert answer["case_events"] is None and answer["status"] == "ok"
    assert answer["reasons"]["case_events"]
    assert [line for line in running.said
            if line.startswith("status: the case events could not be read: OperationalError")]
    text = page(running.client)
    assert 'trailgrep_metrics_collector_errors_total{collector="case_events"} 1\n' in text
    assert "trailgrep_case_events_" not in text and "malformed" not in text
    part = sinks_part(running.client)
    assert part["level"] == "unknown" and "malformed" in part["summary"]


# ----------------------------------------------------------------------------- the outbox


@pytest.fixture
def store(tmp_path):
    made = Store(str(tmp_path / "trailgrep.db"), secret_key="k" * 32, busy_timeout=0.05)
    yield made
    made.close()


def tables(store):
    with store.transaction() as conn:
        return sorted(row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name LIKE 'server_outbox%'"))


def test_the_figures_of_an_outbox_nobody_wrote_to_are_nothing_and_make_no_table(store):
    box = Outbox(store)
    assert box.figures("t") == {"waiting": 0, "begun": 0, "oldest": None, "removed": 0}
    assert tables(store) == []
    box.add("t", {"n": 1}, now=10.0)
    assert tables(store) == ["server_outbox", "server_outbox_removed"]


def test_the_figures_of_a_topic_are_its_own(store):
    box = Outbox(store)
    first = box.add("t", {"n": 1}, now=10.0)
    second = box.add("t", {"n": 2}, now=11.0)
    box.add("u", {"n": 3}, now=5.0)
    assert box.figures("t") == {"waiting": 2, "begun": 0, "oldest": 10.0, "removed": 0}
    assert box.begin(first, now=20.0) and box.begin(second, now=21.0)
    assert box.figures("t") == {"waiting": 2, "begun": 2, "oldest": 10.0, "removed": 0}
    assert box.ack([first]) == 1
    assert box.figures("t") == {"waiting": 1, "begun": 1, "oldest": 11.0, "removed": 0}
    assert box.figures("u") == {"waiting": 1, "begun": 0, "oldest": 5.0, "removed": 0}
    assert box.figures("v") == {"waiting": 0, "begun": 0, "oldest": None, "removed": 0}


def test_the_figures_of_an_outbox_of_an_older_release_are_read_as_they_are(store):
    with store.transaction() as conn:                    # the table as it was first made
        conn.execute("CREATE TABLE server_outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, "
                     "topic TEXT NOT NULL, body TEXT NOT NULL, at REAL NOT NULL)")
        conn.execute("INSERT INTO server_outbox (topic, body, at) VALUES (?, ?, ?)",
                     ("t", '{"n":1}', 5.0))
    box = Outbox(store)
    assert box.figures("t") == {"waiting": 1, "begun": 0, "oldest": 5.0, "removed": 0}
    assert tables(store) == ["server_outbox"]            # reading it changed nothing
    assert box.begin(box.take("t")[0]["seq"], now=6.0)
    assert box.figures("t") == {"waiting": 1, "begun": 1, "oldest": 5.0, "removed": 0}


def test_the_figures_are_read_while_another_process_holds_the_store_for_writing(
        store, tmp_path):
    box = Outbox(store)
    box.add("t", {"n": 1}, now=10.0)
    other = sqlite3.connect(str(tmp_path / "trailgrep.db"), isolation_level=None)
    try:
        other.execute("BEGIN IMMEDIATE")                 # a writer that does not finish
        other.execute("INSERT INTO server_outbox (topic, body, at) VALUES ('t', '{}', 11.0)")
        with pytest.raises(BusyError):
            box.backlog("t")                             # what asks for the write lock waits
        assert box.figures("t") == {"waiting": 1, "begun": 0, "oldest": 10.0, "removed": 0}
        other.execute("COMMIT")
        assert box.figures("t")["waiting"] == 2
    finally:
        other.close()


def test_what_was_removed_is_counted_by_topic_and_read_by_every_process(
        store, tmp_path, monkeypatch):
    monkeypatch.setattr(outbox_module, "MAX_ROWS", 3)
    box = Outbox(store)
    for number in range(101):
        box.add("t", {"n": number}, now=float(number))
    assert box.figures("t") == {"waiting": 3, "begun": 0, "oldest": 98.0, "removed": 98}
    assert box.trimmed == 98
    for number in range(101, 200):
        box.add("t", {"n": number}, now=float(number))
    assert box.figures("t") == {"waiting": 102, "begun": 0, "oldest": 98.0, "removed": 98}
    box.add("t", {"n": 200}, now=200.0)                  # the 201st: it looks again
    box.add("u", {"n": 201}, now=201.0)
    assert box.figures("t") == {"waiting": 3, "begun": 0, "oldest": 198.0, "removed": 198}
    assert box.figures("u") == {"waiting": 1, "begun": 0, "oldest": 201.0, "removed": 0}
    other = Store(str(tmp_path / "trailgrep.db"), secret_key="k" * 32)
    try:
        assert Outbox(other).figures("t") == box.figures("t")
    finally:
        other.close()
