"""A connection that is deleted while its run is under way leaves nothing behind.

Deleting a connection takes its runtime state away with it: where it is, its hours,
the list of the files that still wait. A run of the connection that was under way went
on to its end and wrote all of that again, for a connection that was gone. Nothing
removed it after that. The row stayed, and so did the list of waiting files, which the
retention of landed objects spares for as long as they are listed.

Now the run removes it at its end, and the tick removes it for a connection that
another process deleted, or that was deleted while its run was queued.

Nothing here is timed. The vendor's answer to the first poll is held back until the
connection is deleted.
"""

import json
import os
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

import pytest
from connections_conftest import no_feed_network, trail_records, write_trail

from trailgrep.collect.transport import Response
from trailgrep.connections import Clients, ConnectionsService
from trailgrep.connections import service as service_module
from trailgrep.sources import get_source
from trailgrep.streams.runner import StreamBatch

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}
WAIT = 20.0
#: The tables of the runtime state that hold rows of one connection.
TABLES = ("connection_state", "connection_hours", "connection_delays", "pending_objects",
          "connection_rejects")


def okta_event(number, minute):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % minute,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


class SlowFirstAnswer(object):
    """The vendor. It answers every request with its events at or after the `since`
    the request names. The answer to the first request is held back until `release`
    is set, and has the status `first_status`."""

    def __init__(self):
        self.events = []
        self.requests = []
        self.first_status = 200
        self.entered = threading.Event()
        self.release = threading.Event()
        self._first = threading.Lock()
        self._held = False

    def __call__(self, request):
        with self._first:
            hold, self._held = not self._held, True
            self.requests.append(request)
        since = (parse_qs(urlsplit(request.url).query).get("since") or [""])[0][:19]
        found = [event for event in self.events if event["published"][:19] >= since]
        if hold:
            self.entered.set()
            assert self.release.wait(WAIT), "the test never let the first poll return"
            if self.first_status != 200:
                return Response(self.first_status, {}, b'{"errorSummary": "not now"}')
        return Response(200, {}, json.dumps(found).encode("utf-8"))


@pytest.fixture
def transport():
    return SlowFirstAnswer()


def _service(app, clock, transport, rules):
    clients = Clients(app.config, collector_transport=transport, clock=clock,
                      sleep=lambda seconds: None)
    clients.feed_transport = no_feed_network
    return ConnectionsService(app, clients=clients, rules_dir=rules)


@pytest.fixture
def rules(tmp_path):
    """A folder without rule packs: nothing here is about them, and reading the
    shipped ones takes seconds."""
    folder = tmp_path / "rules"
    folder.mkdir()
    return str(folder)


@pytest.fixture
def svc(app, clock, transport, rules):
    service = _service(app, clock, transport, rules)
    app.services["connections"] = service
    return service


@pytest.fixture
def other(app, clock, transport, rules):
    """The connections service of a second process on the same data directory: its
    own handle on the runtime state and its own worker. It runs nothing here."""
    return _service(app, clock, transport, rules)


def left(app, connection_id):
    """What the runtime state holds for a connection: the number of rows by table."""
    db = sqlite3.connect(os.path.join(app.config["data_dir"], "connections.db"))
    try:
        counts = {table: db.execute("SELECT COUNT(*) FROM %s WHERE id = ?" % (table,),
                                    (connection_id,)).fetchone()[0] for table in TABLES}
    finally:
        db.close()
    return {table: count for table, count in counts.items() if count}


def _connection(api, transport):
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    transport.events = [okta_event(1, 50), okta_event(2, 55)]   # all the vendor has
    return made["id"]


def _run_under_way(svc, clock, transport):
    """Start a tick on a thread. It is inside the vendor's first answer on return."""
    thread = threading.Thread(target=svc.tick, args=(clock.advance(10),), daemon=True)
    thread.start()
    assert transport.entered.wait(WAIT), "the first run never asked the vendor"
    return thread


def _end(transport, thread):
    transport.release.set()
    thread.join(WAIT)
    assert not thread.is_alive()


def _delete(api, connection_id, name="Okta"):
    gone = api("DELETE", "/v1/connections/%s" % connection_id, {"name": name})
    assert gone.status == 200, gone.json_body()


# --- deleted by the process that runs it --------------------------------------------------


def test_a_connection_deleted_during_its_run_leaves_nothing_in_the_runtime_state(
        app, api, svc, transport, clock):
    connection_id = _connection(api, transport)
    thread = _run_under_way(svc, clock, transport)
    try:
        _delete(api, connection_id)
        assert left(app, connection_id) == {}       # the delete took it all away
    finally:
        _end(transport, thread)
    assert left(app, connection_id) == {}, (
        "the run that was under way wrote the state of the deleted connection again")
    assert svc.worker._lives == {}


def test_a_run_that_fails_after_the_delete_leaves_nothing_either(
        app, api, svc, transport, clock):
    """A run that fails writes its error and when to try again."""
    connection_id = _connection(api, transport)
    transport.first_status = 500
    thread = _run_under_way(svc, clock, transport)
    try:
        _delete(api, connection_id)
    finally:
        _end(transport, thread)
    assert left(app, connection_id) == {}


def audit_event(number):
    event = json.loads(json.dumps(get_source("k8s:audit").samples[0]))
    event["auditID"] = "audit-%d" % number
    return event


class HeldReader(object):
    """The reader of a stream that has six records, one to a read. Its second read is
    held back until `release` is set."""

    def __init__(self):
        self.polls = 0
        self.entered = threading.Event()
        self.release = threading.Event()

    def poll(self):
        self.polls += 1
        if self.polls == 2:
            self.entered.set()
            assert self.release.wait(WAIT), "the test never let the second read return"
        if self.polls > 6:
            return []
        return [StreamBatch([audit_event(self.polls)], {"shard-1": str(self.polls)})]

    def commit(self, positions):
        pass

    def close(self):
        pass


def test_the_buffer_files_of_a_deleted_stream_do_not_wait_for_ever(app, api, svc, clock):
    """A stream is read into buffer files, and each is listed as waiting until it is
    indexed. The retention of landed objects spares what is listed. The run that went
    on after the delete listed more of them and could not index them: the engine was
    down. For a connection that is gone, nobody would take them off the list."""
    reader = HeldReader()
    svc.clients.stream_factory = lambda config, state: reader
    made = api("POST", "/v1/connections", {
        "source_type": "k8s:audit", "method": "stream", "name": "EKS audit",
        "skip_checks": True,
        "config": {"kind": "kinesis", "stream": "eks-audit", "region": "us-east-1"}})
    assert made.status == 201, made.json_body()
    connection_id = made.json_body()["id"]
    thread = threading.Thread(target=svc.tick, args=(clock.advance(10),), daemon=True)
    thread.start()
    assert reader.entered.wait(WAIT), "the run never read the stream a second time"
    try:
        assert len(svc.state.all_pending()) == 1        # the file of the first read
        _delete(api, connection_id, "EKS audit")
        assert svc.state.all_pending() == []            # the delete took the list away
        app.engine.down = True
    finally:
        reader.release.set()
        thread.join(WAIT)
    assert not thread.is_alive()
    assert svc.state.all_pending() == [], (
        "buffer files of the deleted connection are listed as waiting, and stay so")
    assert left(app, connection_id) == {}


# --- deleted by another process, or while its run was queued ------------------------------


def test_a_connection_another_process_deleted_is_tidied_up_at_the_next_tick(
        app, api, svc, other, transport, clock):
    """The process that answers the request is not the one that runs the connection.
    It cannot tell the run, which ends when it ends."""
    connection_id = _connection(api, transport)
    thread = _run_under_way(svc, clock, transport)
    try:
        other.delete_connection(connection_id, {"name": "Okta"})
    finally:
        _end(transport, thread)
    assert left(app, connection_id), "the run wrote nothing, so this tests nothing"
    svc.tick(clock.advance(10))
    assert left(app, connection_id) == {}
    assert svc.worker._lives == {}


def test_a_run_that_is_still_going_at_that_tick_tidies_up_when_it_ends(
        app, api, svc, other, transport, clock):
    connection_id = _connection(api, transport)
    thread = _run_under_way(svc, clock, transport)
    try:
        other.delete_connection(connection_id, {"name": "Okta"})
        svc.tick(clock.advance(10))             # finds the connection gone, and its run
    finally:
        _end(transport, thread)
    assert left(app, connection_id) == {}
    assert svc.worker._lives == {}


def test_a_run_that_was_queued_before_the_delete_leaves_nothing(
        app, api, svc, transport, clock):
    """A started service hands a run to a thread with the connection as the tick read
    it. A run that begins after the connection was deleted fails, and writes that."""
    connection_id = _connection(api, transport)
    as_the_tick_read_it = svc.store.get("connections", connection_id)
    _delete(api, connection_id)
    transport.release.set()
    svc._run_queued(as_the_tick_read_it, clock.advance(10))
    assert left(app, connection_id), "the run wrote nothing, so this tests nothing"
    svc.tick(clock.advance(10))
    assert left(app, connection_id) == {}
    assert svc.worker._lives == {}


# --- deleted while its backfill runs ------------------------------------------------------


def progress_rows(app):
    """The backfills the runtime state holds progress of."""
    db = sqlite3.connect(os.path.join(app.config["data_dir"], "connections.db"))
    try:
        return [row[0] for row in db.execute("SELECT id FROM backfill_progress")]
    finally:
        db.close()


class HeldEngine(object):
    """Holds back the engine's answer to one request until `release` is set: the
    second request, or the first one for which `held()` is true."""

    def __init__(self, engine, held=None):
        self.real = engine.ingest
        self.requests = 0
        self.held = held
        self.entered = threading.Event()
        self.release = threading.Event()
        engine.ingest = self.ingest

    def ingest(self, name, events, *args, **kwargs):
        self.requests += 1
        hold = self.held() if self.held is not None else self.requests == 2
        if hold and not self.entered.is_set():
            self.entered.set()
            assert self.release.wait(WAIT), "the test never let the engine answer"
        return self.real(name, events, *args, **kwargs)


def _backfill_under_way(app, api, svc, bucket, trail_draft, clock, name="Trail"):
    """A connection whose backfill of four files is inside its second request to the
    engine. Returns `(connection, engine, thread, what the tick answered or raised)`."""
    for number in range(4):
        write_trail(bucket, "20261220T11%02dZ_file%d" % (number, number),
                    trail_records(2, start_minute=number))
    engine = HeldEngine(app.engine)
    made = api("POST", "/v1/connections", dict(trail_draft, name=name, backfill=True))
    assert made.status == 201, made.json_body()
    ended = {}

    def tick(moment):
        try:
            ended["answer"] = svc.tick(moment)
        except Exception as err:  # noqa: BLE001 - looked at by the test
            ended["raised"] = err
    thread = threading.Thread(target=tick, args=(clock.advance(10),), daemon=True)
    thread.start()
    assert engine.entered.wait(WAIT), "the backfill never came to its second file"
    return made.json_body(), engine, thread, ended


def test_a_connection_deleted_during_its_backfill_ends_the_backfill_without_an_error(
        app, api, svc, bucket, trail_draft, clock):
    """The backfill is deleted with the connection. It stopped, found no record to
    write its end into, and failed on that: out of the tick, or, on a started
    service, as the end of its thread. Its progress stayed in the runtime state."""
    made, engine, thread, ended = _backfill_under_way(app, api, svc, bucket, trail_draft,
                                                      clock)
    backfill_id = made["backfill"]["id"]
    try:
        assert progress_rows(app) == [backfill_id]
        _delete(api, made["id"], "Trail")
        assert progress_rows(app) == []                 # the delete took it away
    finally:
        engine.release.set()
        thread.join(WAIT)
    assert not thread.is_alive()
    assert "raised" not in ended, "the tick failed: %r" % (ended.get("raised"),)
    assert ended["answer"]["backfills"] == 1
    assert progress_rows(app) == [], "the backfill wrote its progress again and it stays"
    assert left(app, made["id"]) == {}
    said = [line for line in app.logs if backfill_id in line]
    assert len(said) == 1 and "was deleted while it ran" in said[0], app.logs
    assert svc.tick(clock.advance(10))["backfills"] == 0


def test_on_a_started_service_the_thread_of_such_a_backfill_ends_without_an_error(
        app, api, svc, bucket, trail_draft, clock, monkeypatch):
    for number in range(4):
        write_trail(bucket, "20261220T11%02dZ_file%d" % (number, number),
                    trail_records(2, start_minute=number))
    unhandled = []
    monkeypatch.setattr(threading, "excepthook", unhandled.append)
    engine = HeldEngine(app.engine, lambda: threading.current_thread().name.startswith(
        "trailgrep-backfill-"))
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail", backfill=True))
    assert made.status == 201, made.json_body()
    backfill_id = made.json_body()["backfill"]["id"]
    svc.start()
    try:
        assert svc.tick(clock.advance(10))["backfills"] == 1
        assert engine.entered.wait(WAIT), "the backfill never came to the engine"
        thread = svc._backfill_threads[backfill_id]
        _delete(api, made.json_body()["id"], "Trail")
        engine.release.set()
        thread.join(WAIT)
        assert not thread.is_alive()
    finally:
        engine.release.set()
        svc.stop()
    assert unhandled == [], "the backfill thread ended with %r" % (
        [args.exc_value for args in unhandled],)
    assert progress_rows(app) == []
    assert left(app, made.json_body()["id"]) == {}
    assert [line for line in app.logs if backfill_id in line and "deleted while it ran"
            in line], app.logs


def test_a_backfill_whose_index_rule_is_deleted_ends_the_same_way(
        app, api, svc, bucket, clock):
    """An index rule without a connection has backfills too, and is deleted with them."""
    for number in range(4):
        write_trail(bucket, "20261220T11%02dZ_file%d" % (number, number),
                    trail_records(2, start_minute=number))
    account = api("POST", "/v1/storage-accounts", {
        "name": "Local", "type": "local", "path": str(bucket)}).json_body()
    rule = api("POST", "/v1/index-rules", {
        "name": "Old trail", "source_type": "aws:cloudtrail", "index": "trail-archive",
        "storage_account_id": account["id"], "prefix": "AWSLogs/"}).json_body()
    started = api("POST", "/v1/backfills", {"index_rule_id": rule["id"]})
    assert started.status == 201, started.json_body()
    backfill_id = started.json_body()["id"]
    engine = HeldEngine(app.engine)
    ended = {}

    def tick(moment):
        try:
            ended["answer"] = svc.tick(moment)
        except Exception as err:  # noqa: BLE001 - looked at by the test
            ended["raised"] = err
    thread = threading.Thread(target=tick, args=(clock.advance(10),), daemon=True)
    thread.start()
    assert engine.entered.wait(WAIT), "the backfill never came to its second file"
    try:
        gone = api("DELETE", "/v1/index-rules/%s" % rule["id"])
        assert gone.status in (200, 204), gone.json_body()
    finally:
        engine.release.set()
        thread.join(WAIT)
    assert not thread.is_alive()
    assert "raised" not in ended, "the tick failed: %r" % (ended.get("raised"),)
    assert progress_rows(app) == []
    assert [line for line in app.logs if backfill_id in line and "deleted while it ran"
            in line], app.logs


def test_a_backfill_that_fails_for_another_reason_still_says_so(
        app, api, svc, bucket, trail_draft, clock, monkeypatch):
    """Only a backfill whose record is gone ends this way."""
    write_trail(bucket, "20261220T1100Z_file0", trail_records(2))
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail", backfill=True))
    backfill_id = made.json_body()["backfill"]["id"]

    def broken(svc, backfill_id):
        raise RuntimeError("the worker broke")
    monkeypatch.setattr(service_module.backfills, "run", broken)
    with pytest.raises(RuntimeError, match="the worker broke"):
        svc.tick(clock.advance(10))
    assert not [line for line in app.logs if backfill_id in line]


# --- what must stay ----------------------------------------------------------------------


def _change(api, connection_id):
    changed = api("PUT", "/v1/connections/%s" % connection_id, {"expected_cadence": "5m"})
    assert changed.status == 200, changed.json_body()


def _pause(api, connection_id):
    done = api("POST", "/v1/connections/%s/pause" % connection_id)
    assert done.status == 200, done.json_body()


@pytest.mark.parametrize("how", [_change, _pause], ids=["change request", "pause"])
def test_a_connection_that_is_changed_during_its_run_keeps_its_state(
        app, api, svc, transport, clock, how):
    """The run drops what the worker keeps for it, as after a delete. Its state is
    where the next poll begins, and stays."""
    connection_id = _connection(api, transport)
    thread = _run_under_way(svc, clock, transport)
    try:
        how(api, connection_id)
    finally:
        _end(transport, thread)
    assert connection_id not in svc.worker._lives       # dropped by the run at its end
    state = svc.state.get(connection_id)
    assert state.get("cursor") and state.get("last_run_at"), state
    assert sorted(event["uuid"] for event in app.engine.events(INDEX)) == ["uuid-1", "uuid-2"]


def test_a_connection_the_tick_did_not_list_keeps_its_state(
        app, api, svc, transport, clock, monkeypatch):
    """The tick drops what the worker keeps for a connection it did not list. One that
    is in the store all the same, made while the tick was at work, keeps its state."""
    connection_id = _connection(api, transport)
    transport.release.set()
    svc.tick(clock.advance(10))
    before = svc.state.get(connection_id)
    assert before.get("cursor") and connection_id in svc.worker._lives
    listed = svc.store.list_all
    monkeypatch.setattr(svc.store, "list_all", lambda kind, *more: (
        [] if kind == "connections" else listed(kind, *more)))
    svc.tick(clock.advance(10))
    monkeypatch.undo()
    assert connection_id not in svc.worker._lives
    assert svc.state.get(connection_id) == before


def test_tidying_up_that_fails_is_logged_and_stops_nothing(
        app, api, svc, other, transport, clock, monkeypatch):
    connection_id = _connection(api, transport)
    transport.release.set()
    svc.tick(clock.advance(10))
    other.delete_connection(connection_id, {"name": "Okta"})
    svc.state.update(connection_id, last_run_at=1.0)    # what a run wrote after that

    def locked(connection_id):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(svc.state, "delete", locked)
    assert svc.tick(clock.advance(10))["ran"] == 0      # the tick does not fail
    monkeypatch.undo()
    said = [line for line in app.logs if connection_id in line and "could not be removed"
            in line]
    assert len(said) == 1 and "database is locked" in said[0], app.logs
    assert left(app, connection_id) == {"connection_state": 1}
