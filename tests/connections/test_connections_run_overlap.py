"""A connection that is changed while its run is under way.

"A connection never overlaps with itself: its run holds a lock, and a tick that finds
the lock taken skips it." The lock is in what the worker keeps for a connection, and
every change of a connection (the change request, pause, resume, rotate, delete) drops
what the worker keeps. Dropping it under a run threw the lock away with it: the next
tick made a new one and ran the connection beside the run that was still going, both
polled the vendor from the same cursor, and the events were stored twice.

Nothing here is timed. The vendor's answer to the first poll is held back until the
change and the next tick are over.
"""

import json
import threading
from urllib.parse import parse_qs, urlsplit

import pytest
from connections_conftest import no_feed_network

from trailgrep.collect.transport import Response
from trailgrep.connections import Clients, ConnectionsService

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}
WAIT = 20.0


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
    the request names, as the real API does. The answer to the first request is held
    back until `release` is set."""

    def __init__(self):
        self.events = []
        self.requests = []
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
        return Response(200, {}, json.dumps(found).encode("utf-8"))


@pytest.fixture
def transport():
    return SlowFirstAnswer()


@pytest.fixture
def svc(app, clock, transport, tmp_path):
    """The service of the other tests, without rule packs: nothing here is about
    them, and reading them takes seconds."""
    rules = tmp_path / "rules"
    rules.mkdir()
    clients = Clients(app.config, collector_transport=transport, clock=clock,
                      sleep=lambda seconds: None)
    clients.feed_transport = no_feed_network
    service = ConnectionsService(app, clients=clients, rules_dir=str(rules))
    app.services["connections"] = service
    return service


def _uuids(app):
    return sorted(event["uuid"] for event in app.engine.events(INDEX))


def _connection(api, transport):
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    transport.events = [okta_event(1, 50), okta_event(2, 55)]   # all the vendor has
    return made["id"]


def _run_under_way(svc, clock, transport):
    """Start a tick on a thread. It is inside the vendor's first answer on return."""
    ticked = {}

    def first_tick(moment):
        ticked["first"] = svc.tick(moment)
    thread = threading.Thread(target=first_tick, args=(clock.advance(10),), daemon=True)
    thread.start()
    assert transport.entered.wait(WAIT), "the first run never asked the vendor"
    return thread, ticked


def _change(api, connection_id):
    changed = api("PUT", "/v1/connections/%s" % connection_id, {"expected_cadence": "5m"})
    assert changed.status == 200, changed.json_body()


def _pause_and_resume(api, connection_id):
    for step in ("pause", "resume"):
        done = api("POST", "/v1/connections/%s/%s" % (connection_id, step))
        assert done.status == 200, done.json_body()


def _rotate(api, connection_id):
    rotated = api("POST", "/v1/connections/%s/rotate" % connection_id,
                  {"config": {"api_token": "test-token-2-not-real"}})
    assert rotated.status == 200, rotated.json_body()


CHANGES = {"change request": _change, "pause and resume": _pause_and_resume,
           "rotate": _rotate}


def test_without_a_change_the_tick_during_a_run_skips_the_connection(
        app, api, svc, transport, clock):
    """The control: the same answers and ticks with no change during the run."""
    _connection(api, transport)
    thread, _ = _run_under_way(svc, clock, transport)
    try:
        second = svc.tick(clock.advance(10))
    finally:
        transport.release.set()
        thread.join(WAIT)
    assert not thread.is_alive()
    for _ in range(4):
        svc.tick(clock.advance(1000))
    assert second["ran"] == 0 and second["skipped"] == 1
    assert _uuids(app) == ["uuid-1", "uuid-2"]


@pytest.mark.parametrize("how", sorted(CHANGES))
def test_a_tick_skips_a_connection_that_was_changed_while_its_run_goes_on(
        app, api, svc, transport, clock, how):
    connection_id = _connection(api, transport)
    thread, _ = _run_under_way(svc, clock, transport)
    try:
        CHANGES[how](api, connection_id)
        asked = len(transport.requests)
        second = svc.tick(clock.advance(10))    # the first run still has the connection
        polled_again = len(transport.requests) - asked
    finally:
        transport.release.set()
        thread.join(WAIT)
    assert not thread.is_alive()
    assert second["ran"] == 0 and second["skipped"] == 1, (
        "the tick during the run answered %r: it ran the connection beside the run that "
        "was still going" % (second,))
    assert polled_again == 0


@pytest.mark.parametrize("how", sorted(CHANGES))
def test_the_events_of_a_poll_are_stored_once_when_the_connection_changes_meanwhile(
        app, api, svc, transport, clock, how):
    connection_id = _connection(api, transport)
    thread, _ = _run_under_way(svc, clock, transport)
    try:
        CHANGES[how](api, connection_id)
        svc.tick(clock.advance(10))
    finally:
        transport.release.set()
        thread.join(WAIT)
    assert not thread.is_alive()
    # The run that was under way is not harmed by the change: it indexed its poll.
    assert _uuids(app) == ["uuid-1", "uuid-2"]
    state = svc.state.get(connection_id)
    assert "last_error" not in state and "consecutive_errors" not in state, state
    for _ in range(4):
        svc.tick(clock.advance(1000))
    assert _uuids(app) == ["uuid-1", "uuid-2"], (
        "the vendor has two events and the index holds %d" % len(_uuids(app)))


def test_the_run_after_a_rotation_uses_the_new_credential(app, api, svc, transport, clock):
    """What the worker keeps is dropped when the run ends, so nothing of before the
    change is used again."""
    connection_id = _connection(api, transport)
    thread, _ = _run_under_way(svc, clock, transport)
    try:
        _rotate(api, connection_id)
    finally:
        transport.release.set()
        thread.join(WAIT)
    assert not thread.is_alive()
    assert connection_id not in svc.worker._lives   # dropped by the run at its end
    before = len(transport.requests)
    assert svc.tick(clock.advance(1000))["ran"] == 1
    later = transport.requests[before:]
    assert later, "the connection was not polled again"
    for request in later:
        assert "test-token-2-not-real" in str(request.headers), request.headers
    assert _uuids(app) == ["uuid-1", "uuid-2"]


def test_a_connection_deleted_while_its_run_goes_on_is_not_run_again(
        app, api, svc, transport, clock):
    connection_id = _connection(api, transport)
    thread, _ = _run_under_way(svc, clock, transport)
    try:
        gone = api("DELETE", "/v1/connections/%s" % connection_id, {"name": "Okta"})
        assert gone.status == 200, gone.json_body()
        second = svc.tick(clock.advance(10))
        asked = len(transport.requests)
    finally:
        transport.release.set()
        thread.join(WAIT)
    assert not thread.is_alive()
    assert second["ran"] == 0 and asked == 1
    assert not [line for line in app.logs if "stopped" in line], app.logs
    assert svc.worker._lives == {}
    svc.tick(clock.advance(1000))
    assert len(transport.requests) == 1     # nothing polls a connection that is gone


def test_a_started_service_does_not_run_a_changed_connection_beside_its_run(
        app, api, svc, transport, clock):
    """The same through the run threads of a started service: the run the second tick
    hands to a thread finds the connection taken and does nothing."""
    connection_id = _connection(api, transport)
    real, results, ended = svc.worker.run, [], threading.Semaphore(0)

    def run(record, now=None, stop=None):
        try:
            results.append(real(record, now, stop))
            return results[-1]
        finally:
            ended.release()
    svc.worker.run = run
    svc.start()
    try:
        svc.tick(clock.advance(10))
        assert transport.entered.wait(WAIT), "the first run never asked the vendor"
        _change(api, connection_id)
        svc.tick(clock.advance(10))
        assert ended.acquire(timeout=WAIT), "the second run never ended"
        assert results == [False] and len(transport.requests) == 1
        transport.release.set()
        assert ended.acquire(timeout=WAIT), "the first run never ended"
    finally:
        transport.release.set()
        svc.stop()
    assert results == [False, True]
    assert _uuids(app) == ["uuid-1", "uuid-2"]


def test_what_is_kept_for_a_connection_that_is_not_running_is_dropped_at_once(
        api, svc, transport, clock):
    connection_id = _connection(api, transport)
    transport.release.set()
    svc.tick(clock.advance(10))
    live = svc.worker._lives[connection_id]
    svc.worker.forget(connection_id)
    assert connection_id not in svc.worker._lives
    assert live.runner is None and live.collector is None and not live.lock.locked()
    svc.worker.forget(connection_id)        # and a second time changes nothing
    assert svc.tick(clock.advance(1000))["ran"] == 1


def test_closing_the_worker_under_a_run_leaves_the_run_what_it_works_with(
        app, api, svc, transport, clock):
    """`stop` closes the worker. A run that is still going keeps its collector and its
    ingest runner until it ends, instead of failing on parts that were taken away."""
    connection_id = _connection(api, transport)
    thread, _ = _run_under_way(svc, clock, transport)
    try:
        svc.worker.close()
        live = svc.worker._lives[connection_id]
        assert live.lock.locked() and live.runner is not None
    finally:
        transport.release.set()
        thread.join(WAIT)
    assert not thread.is_alive()
    assert _uuids(app) == ["uuid-1", "uuid-2"]
    assert "last_error" not in svc.state.get(connection_id)
    assert svc.worker._lives == {}
