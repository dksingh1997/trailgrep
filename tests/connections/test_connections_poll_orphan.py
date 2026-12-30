"""A poll that stops between writing its buffer files and remembering them.

The events of a poll were written to buffer files first and written down as the poll
that waits after that. A run that stopped in between (the process was killed, the state
database refused the write, the store refused the second file) left files under the
prefix of the connection that nothing knew of. The live path recovered: the cursor had
not moved, the vendor was asked again, and every event was indexed once from new files.
But the first files had "not been read yet", which is what a backfill of the connection
reads, so a later backfill stored those events a second time and said it was done.

Now the poll is written down before its files are written, with the names the files
will have. A run that stops after that leaves a poll of which some files are not there,
which is asked for again like any poll that lost a file: what is there is indexed, and
is left out of the vendor's next answer. No file exists that the connection does not
know of, so a backfill finds nothing to read a second time. A file of a forgotten poll
that is still in the store and is not what was written is marked as given up, so that a
backfill does not read that either.
"""

import errno
import gzip
import json
import sqlite3

import pytest

from trailgrep.connections import ConnectionsService
from trailgrep.connections import runner as running

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}


class Killed(BaseException):
    """The process is killed at a step: no `except Exception` of the product sees it."""


def okta_event(number, minute=50):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % minute,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


def stored(app):
    return sorted(event["uuid"] for event in app.engine.events(INDEX))


def per_file(monkeypatch, events):
    """Make a buffer file hold this many events (they are all of one size)."""
    line = len(json.dumps(okta_event(1), separators=(",", ":")).encode("utf-8")) + 1
    monkeypatch.setattr(running, "MAX_BYTES", line * events)


def landed(svc):
    return [info.key for info in svc.clients.system_store().list("collect/")]


def unknown(svc, connection_id):
    """The buffer files in the store that the connection does not know of: they are
    not named by the poll that waits, and nothing is written down about reading them."""
    state = svc.state.get(connection_id)
    known = set((state.get("pending") or {}).get("keys") or [])
    known.update(entry["key"] for entry in (state.get("refetch") or {}).get("restore") or [])
    rule = svc.worker.live(connection_id).plan
    found = []
    for info in svc.clients.system_store().list("collect/"):
        if info.key not in known and (
                rule is None or svc.file_state.get(rule.rule.id, info.key, info.etag) is None):
            found.append(info.key)
    return found


def restarted(app, svc):
    """The process starts again on the same data folder."""
    again = ConnectionsService(app, clients=svc.clients)
    app.services["connections"] = again
    return again


def backfilled(api, svc, clock, connection_id):
    """Somebody backfills the connection, for instance to fill a gap."""
    started = api("POST", "/v1/backfills", {"connection_id": connection_id})
    assert started.status in (200, 201, 202), started.json_body()
    for _ in range(3):
        svc.tick(clock.advance(1000))
    done = api("GET", "/v1/backfills/%s" % started.json_body()["id"]).json_body()
    assert done["status"] == "done", done
    return done


def stop_when_the_poll_is_saved(svc, monkeypatch, error, at=1):
    """Stop the run with `error` at the `at`-th time it writes the poll down."""
    real = svc.state.update
    seen = [0]

    def update(connection_id, **changes):
        if isinstance(changes.get("pending"), dict):
            seen[0] += 1
            if seen[0] == at:
                raise error
        return real(connection_id, **changes)
    monkeypatch.setattr(svc.state, "update", update)


def stop_at_a_write(svc, monkeypatch, error, at):
    """Stop the run with `error` at the `at`-th buffer file it writes."""
    store = svc.clients.system_store()
    real = store.put
    seen = [0]

    def put(key, data, *args, **kwargs):
        seen[0] += 1
        if seen[0] == at:
            raise error
        return real(key, data, *args, **kwargs)
    monkeypatch.setattr(store, "put", put)


@pytest.mark.parametrize("how", ["killed", "state database full"])
def test_a_backfill_after_an_interrupted_poll_stores_no_event_twice(
        app, api, svc, transport, clock, monkeypatch, how):
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    events = [okta_event(number, 50 + number) for number in range(5)]
    wanted = sorted(event["uuid"] for event in events)

    # The poll: the vendor answers, and the run stops where the poll is written down.
    transport.add(200, events)
    if how == "killed":
        stop_when_the_poll_is_saved(svc, monkeypatch, Killed())
        with pytest.raises(Killed):
            svc.tick(clock.advance(10))
    else:
        stop_when_the_poll_is_saved(
            svc, monkeypatch, sqlite3.OperationalError("database or disk is full"))
        svc.tick(clock.advance(10))
        assert svc.state.get(made["id"])["last_error"]
    monkeypatch.undo()
    assert stored(app) == [] and "cursor" not in svc.state.get(made["id"])

    # The process starts again (for the kill), and the next run asks the vendor again.
    again = restarted(app, svc) if how == "killed" else svc
    transport.add(200, events)            # the same question gets the same answer
    transport.quiet()
    again.tick(clock.advance(1000))
    assert stored(app) == wanted          # the live path is right: every event once
    assert "pending" not in again.state.get(made["id"])

    done = backfilled(api, again, clock, made["id"])
    assert stored(app) == wanted, (
        "the vendor held %d events; the index holds %d after the backfill (%s, "
        "%d events read from %d object(s) that were 'not read yet')"
        % (len(wanted), len(stored(app)), done["status"],
           done["progress"]["events"], done["progress"]["objects_done"]))
    assert unknown(again, made["id"]) == []


@pytest.mark.parametrize("how", ["killed", "the store refuses the write"])
def test_a_poll_that_stops_while_its_files_are_written_leaves_no_file_unknown(
        app, api, svc, transport, clock, monkeypatch, how):
    """Three files; the run stops at the second. The first is in the store."""
    per_file(monkeypatch, 2)
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    events = [okta_event(number) for number in range(6)]
    wanted = sorted(event["uuid"] for event in events)
    transport.add(200, events)
    if how == "killed":
        stop_at_a_write(svc, monkeypatch, Killed(), at=2)
        with pytest.raises(Killed):
            svc.tick(clock.advance(10))
    else:
        stop_at_a_write(svc, monkeypatch,
                        OSError(errno.ENOSPC, "No space left on device"), at=2)
        svc.tick(clock.advance(10))
        assert svc.state.get(made["id"])["last_error"]
    monkeypatch.undo()
    per_file(monkeypatch, 2)
    assert len(landed(svc)) == 1 and "cursor" not in svc.state.get(made["id"])

    again = restarted(app, svc) if how == "killed" else svc
    transport.add(200, events)
    transport.quiet()
    for _ in range(3):
        again.tick(clock.advance(1000))
    assert stored(app) == wanted
    state = again.state.get(made["id"])
    assert "pending" not in state and "cursor" in state
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy"

    backfilled(api, again, clock, made["id"])
    assert stored(app) == wanted
    assert unknown(again, made["id"]) == []


def test_what_an_interrupted_poll_says_is_that_it_was_interrupted(
        app, api, svc, transport, clock, monkeypatch):
    """The files that are not there were never written: no disk has to be looked at."""
    per_file(monkeypatch, 2)
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    events = [okta_event(number) for number in range(4)]
    transport.add(200, events)
    stop_at_a_write(svc, monkeypatch, Killed(), at=2)
    with pytest.raises(Killed):
        svc.tick(clock.advance(10))
    monkeypatch.undo()
    per_file(monkeypatch, 2)
    again = restarted(app, svc)
    again.tick(clock.advance(1000))
    # The file that was written is indexed; the poll is asked for again for the rest.
    assert stored(app) == ["uuid-0", "uuid-1"]
    error = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()[
        "errors"]["last_error"]
    assert "was not written before the poll was interrupted" in error["message"]
    assert "asked for again" in error["message"]
    assert "Nothing is lost" in error["fix"] and "mounted" not in error["fix"]
    transport.add(200, events)
    transport.quiet()
    again.tick(clock.advance(1000))
    assert stored(app) == ["uuid-0", "uuid-1", "uuid-2", "uuid-3"]
    assert len(transport.requests) == 2    # the poll, and the same question again


def test_a_poll_killed_after_its_files_were_written_is_indexed_from_them(
        app, api, svc, transport, clock, monkeypatch):
    """Every file is in the store and the poll names them; what the store calls them
    was not written down yet. They are indexed, and the vendor is not asked again."""
    per_file(monkeypatch, 2)
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    events = [okta_event(number) for number in range(5)]
    wanted = sorted(event["uuid"] for event in events)
    transport.add(200, events)
    stop_when_the_poll_is_saved(svc, monkeypatch, Killed(), at=2)
    try:
        svc.tick(clock.advance(10))
    except Killed:
        pass
    monkeypatch.undo()
    per_file(monkeypatch, 2)
    again = restarted(app, svc)
    transport.quiet()
    again.tick(clock.advance(1000))
    assert stored(app) == wanted and len(landed(again)) == 3
    state = again.state.get(made["id"])
    assert "pending" not in state and "cursor" in state
    assert len(transport.requests) == 2    # the poll, and the one after the cursor moved
    backfilled(api, again, clock, made["id"])
    assert stored(app) == wanted and unknown(again, made["id"]) == []


def test_a_file_of_a_forgotten_poll_with_other_content_is_not_read_by_a_backfill(
        app, api, svc, transport, clock, engine):
    """A buffer file that is not what the poll wrote is asked for again from the vendor.
    The file is still in the store. What it holds now is nobody's events."""
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    events = [okta_event(1), okta_event(2)]
    transport.add(200, events)
    engine.down = True
    svc.tick(clock.advance(10))
    engine.down = False
    key, = svc.state.get(made["id"])["pending"]["keys"]
    svc.clients.system_store().put(key, gzip.compress(
        json.dumps(okta_event(99), separators=(",", ":")).encode("utf-8") + b"\n"))

    transport.add(200, events)
    transport.quiet()
    for _ in range(3):
        svc.tick(clock.advance(1000))
    assert stored(app) == ["uuid-1", "uuid-2"]
    backfilled(api, svc, clock, made["id"])
    assert stored(app) == ["uuid-1", "uuid-2"]
    assert unknown(svc, made["id"]) == []


def test_a_poll_without_events_writes_no_file_and_no_poll_down(
        app, api, svc, transport, clock):
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    transport.quiet()
    svc.tick(clock.advance(10))
    state = svc.state.get(made["id"])
    assert "pending" not in state and "cursor" in state and landed(svc) == []
    assert state.get("last_error") is None
