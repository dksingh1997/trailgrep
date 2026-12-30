"""A pushed batch that is stored, and whose bookkeeping fails right after.

The receivers keep a batch in steps: write the events as a buffer object, remember the
object as pending, note the receive time and the count on the connection, record usage.
After the second step the events are on their way to the index: the next tick indexes
every pending object. A failure of a later step must not be told to the sender as "not
stored", because every sender then sends the batch again (a syslog listener keeps its
lines for the next flush, an HTTP sender repeats the request) and each event is indexed
twice.

The fault here is the write of the connection's state row failing as SQLite fails when
the disk is full, for that statement only. Every door is tried, because all of them end
in the same place.
"""

import json
import sqlite3

import pytest

from intake_testlib import bearer, export_request, indexed, log_record

LISTENERS = "/v1/intake/listeners"
T1 = 1797767990123456789   # 2026-12-20T11:59:50.123456789Z


class DiskFull(object):
    """Stands in for the SQLite connection of the connections' runtime state. After
    `arm(times)` that many writes of a connection's state row fail as SQLite fails
    when the disk is full; everything else goes to the real database."""

    def __init__(self, real):
        self._real = real
        self.left = 0
        self.failed = 0

    def arm(self, times=1):
        self.left = times

    def execute(self, sql, *args):
        if self.left and sql.startswith("INSERT OR REPLACE INTO connection_state"):
            self.left -= 1
            self.failed += 1
            raise sqlite3.OperationalError("database or disk is full")
        return self._real.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.fixture
def disk(svc):
    svc.state._db = DiskFull(svc.state._db)
    return svc.state._db


def ndjson(*items):
    return b"".join(json.dumps(item).encode("utf-8") + b"\n" for item in items)


def http_push(receiver, token):
    return ("/v1/collect/http/%s" % receiver, ndjson({"n": 0}, {"n": 1}), bearer(token))


def hec_event(receiver, token):
    return ("/services/collector/event", ndjson({"event": {"n": 0}}, {"event": {"n": 1}}),
            {"Authorization": "Splunk %s" % token})


def hec_raw(receiver, token):
    return ("/services/collector/raw", ndjson({"n": 0}, {"n": 1}),
            {"Authorization": "Splunk %s" % token})


def otlp(receiver, token):
    body = export_request([log_record(time=T1, body="first"),
                           log_record(time=T1 + 1, body="second")])
    return ("/v1/collect/otlp/%s/v1/logs" % receiver, body,
            dict(bearer(token), **{"Content-Type": "application/x-protobuf"}))


def elastic(receiver, token):
    return ("/v1/collect/elastic/%s/_bulk" % receiver,
            ndjson({"index": {}}, {"n": 0}, {"index": {}}, {"n": 1}), bearer(token))


DOORS = [http_push, hec_event, hec_raw, otlp, elastic]


def send_until_accepted(api, door, receiver, token, tries=3):
    """What a sender does with the documented contract: keep the events and send the
    request again until it is answered 200. Returns the answers it got."""
    url, body, headers = door(receiver, token)
    answers = []
    for _ in range(tries):
        answers.append(api("POST", url, body=body, headers=headers).status)
        if answers[-1] == 200:
            break
    return answers


def test_syslog_lines_are_stored_once_when_the_note_after_storing_fails(
        app, api, svc, push, intake, layer, clock, disk):
    connection, _, receiver = push
    intake.start()
    created = api("POST", LISTENERS, {"name": "edge", "protocol": "udp", "port": 5514,
                                      "receiver_id": receiver})
    assert created.status == 201, created.json_body()
    (live,) = intake.listeners.running()
    lines = [b"<13>line-%d" % number for number in range(3)]
    for line in lines:
        layer.bound[("udp", 5514)].incoming.append((line, ("10.0.0.1", 1)))
        assert live.udp_step()

    disk.arm()
    rounds = [intake.tick()["stored"] for _ in range(3)]    # three rounds of the flusher
    assert disk.failed == 1                 # the fault was met, after the object was kept

    assert rounds == [3, 0, 0]              # stored in the first round, and said so
    shown = api("GET", "%s/%s" % (LISTENERS, created.json_body()["id"])).json_body()
    assert shown["last_error"] is None      # nothing "could not be stored"
    assert (shown["counters"]["stored"], shown["counters"]["buffered"]) == (3, 0)
    events = indexed(app, svc, clock, connection["index"])
    assert sorted(event["message"] for event in events) == sorted(
        line.decode() for line in lines)


@pytest.mark.parametrize("door", DOORS, ids=[door.__name__ for door in DOORS])
def test_a_push_whose_note_after_storing_fails_is_answered_as_stored_and_indexed_once(
        app, api, svc, push, clock, disk, door):
    connection, token, receiver = push
    disk.arm()
    answers = send_until_accepted(api, door, receiver, token)
    assert disk.failed == 1
    # The events are stored, so the answer says so: an error here is what makes the
    # sender send them a second time.
    assert answers == [200]
    assert len(svc.state.pending(connection["id"], 1000)) == 1
    assert any("could not be noted" in line and "disk is full" in line for line in app.logs)
    assert len(indexed(app, svc, clock, connection["index"])) == 2


def test_what_could_not_be_noted_is_noted_with_the_next_batch(app, api, svc, push, clock,
                                                              disk):
    connection, token, receiver = push
    first_at = clock.now
    disk.arm()
    assert send_until_accepted(api, http_push, receiver, token) == [200]
    assert svc.state.get(connection["id"]).get("received_total") is None   # not noted yet
    clock.advance(30)
    assert send_until_accepted(api, hec_event, receiver, token) == [200]
    state = svc.state.get(connection["id"])
    assert state["received_total"] == 4                 # both batches
    assert state["first_received_at"] == first_at       # when the first one arrived
    assert state["last_received_at"] == first_at + 30
    assert send_until_accepted(api, http_push, receiver, token) == [200]
    assert svc.state.get(connection["id"])["received_total"] == 6   # and counted once
    assert sorted(event["n"] for event in indexed(app, svc, clock, connection["index"])) == [
        0, 0, 0, 1, 1, 1]                               # three requests, each stored once


def test_no_push_is_refused_or_doubled_while_the_note_keeps_failing(app, api, svc, push,
                                                                    clock, disk):
    connection, token, receiver = push
    disk.arm(3)
    answers = [send_until_accepted(api, http_push, receiver, token, tries=1)
               for _ in range(3)]
    assert answers == [[200], [200], [200]] and disk.failed == 3
    assert len(indexed(app, svc, clock, connection["index"])) == 6
    assert send_until_accepted(api, http_push, receiver, token) == [200]
    assert svc.state.get(connection["id"])["received_total"] == 8
    assert len(indexed(app, svc, clock, connection["index"])) == 8


def test_a_batch_that_was_not_stored_is_still_refused(app, api, svc, push, clock,
                                                      monkeypatch):
    """The guarantee the other way round: when the pending note itself fails, nothing
    is on its way to the index, the sender is told so, and its retry is stored once."""
    connection, token, receiver = push
    real = svc.state.add_pending
    failed = []

    def add_pending(connection_id, keys):
        if not failed:
            failed.append(keys)
            raise sqlite3.OperationalError("database or disk is full")
        return real(connection_id, keys)
    monkeypatch.setattr(svc.state, "add_pending", add_pending)
    assert send_until_accepted(api, http_push, receiver, token) == [503, 200]
    assert sorted(event["n"] for event in indexed(app, svc, clock, connection["index"])) == [
        0, 1]
