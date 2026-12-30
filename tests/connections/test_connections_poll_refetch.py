"""A poll of which a part of the buffer files is lost: every event is stored once.

The events of one poll are written to buffer files and indexed from them, and the
cursor of the vendor moves when all of them are indexed. When a file of the poll is not
in the store any more, the vendor is asked for the same events again. What was already
indexed of that poll, from the files that were still there or before the file went, came
back with that answer and was stored a second time, and the connection said it was
healthy.

Now the connection writes down, with the poll, which event went into which file. What is
indexed of a poll that has to be asked for again is remembered and is left out of the
vendor's next answers, a file that was indexed in part is written again with the same
events and goes on where it stopped, and a file that was indexed to its end is not
missed at all.
"""

import gzip
import json

import pytest

from connections_conftest import FlakyEngine
from trailgrep.connections import runner as running
from trailgrep.engine import EngineError

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "00secret-token-value"}}


def okta_event(number, minute=50):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % minute,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


def batch(*numbers):
    return [okta_event(number) for number in numbers]


def stored(app):
    """The ids of the events the engine holds, in order, with every repeat."""
    return sorted(event["uuid"] for event in app.engine.events(INDEX))


def health_of(api, connection_id):
    return api("GET", "/v1/connections/%s/health" % connection_id).json_body()


def last_error(api, connection_id):
    return health_of(api, connection_id)["errors"]["last_error"]


def said(api, connection_id):
    """What the last run said went wrong; nothing when it went well."""
    return (last_error(api, connection_id) or {}).get("message") or ""


def per_file(monkeypatch, events):
    """Make a buffer file hold this many events (they are all of one size)."""
    line = len(json.dumps(okta_event(1), separators=(",", ":")).encode("utf-8")) + 1
    monkeypatch.setattr(running, "MAX_BYTES", line * events)


def waiting_poll(api, svc, transport, clock, engine, numbers):
    """A pull connection whose first poll is buffered and not indexed: the engine was
    down. From then on the vendor answers the same events whenever it is asked from
    the position before them. Returns `(connection id, keys of the buffer files in the
    order of the events)`."""
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    transport.add(200, batch(*numbers))
    engine.down = True
    svc.tick(clock.advance(10))
    engine.down = False
    transport.quiet(batch(*numbers))
    state = svc.state.get(made["id"])
    assert "cursor" not in state
    return made["id"], list(state["pending"]["keys"])


def run(svc, clock):
    """One run of every connection, late enough for any wait after a failure."""
    svc.tick(clock.advance(1000))


def clean(svc, connection_id):
    """The state after a poll that is indexed whole: nothing is waiting, nothing is
    remembered of a poll that was asked for again, and the cursor has moved."""
    state = svc.state.get(connection_id)
    assert "pending" not in state and "refetch" not in state
    assert state["cursor"]["value"] is not None
    return state


def store_of(svc):
    return svc.clients.system_store()


def read(svc, key):
    with store_of(svc).open(key) as stream:
        return stream.read()


def runner_of(svc, connection_id):
    return svc.worker.live(connection_id).runner


def accept(engine, monkeypatch, requests):
    """Let the engine take this many more requests and refuse every one after them."""
    left = [requests]
    real = FlakyEngine.ingest

    def ingest(self, name, events, *args, **kwargs):
        if left[0] <= 0:
            raise EngineError("engine is down", status=503)
        left[0] -= 1
        return real(self, name, events, *args, **kwargs)

    monkeypatch.setattr(FlakyEngine, "ingest", ingest)
    return left


# -- the shape of the review: one of two files is gone, nothing was indexed yet --------

def test_one_of_two_buffer_files_gone_stores_every_event_once(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    assert len(keys) == 2
    svc.clients.system_store().delete(keys[0])
    svc.tick(clock.advance(1000))
    # The run that finds the file gone fails and says so; the cursor has not moved.
    error = last_error(api, connection_id)
    assert error["kind"] == "other" and keys[0] in error["message"]
    assert "asked for again" in error["message"]
    assert "cursor" not in svc.state.get(connection_id)
    assert health_of(api, connection_id)["status"] != "healthy"
    # The vendor is asked from the same position and answers the same two events.
    wanted = svc.state.get(connection_id)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    state = clean(svc, connection_id)
    assert state["events_total"] == 2
    assert health_of(api, connection_id)["status"] == "healthy"
    assert len(transport.requests) == 2
    # Asked again and again, the vendor's answer holds nothing new any more.
    run(svc, clock)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    assert "refetch" in wanted and clean(svc, connection_id)["events_total"] == 2


def test_both_buffer_files_gone_stores_every_event_once(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    for key in keys:
        store_of(svc).delete(key)
    run(svc, clock)
    assert stored(app) == []
    assert keys[0] in said(api, connection_id) and "and 1 more" in said(api, connection_id)
    assert "cursor" not in svc.state.get(connection_id)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    assert clean(svc, connection_id)["events_total"] == 2
    assert health_of(api, connection_id)["status"] == "healthy"


@pytest.mark.parametrize("gone", [0, 1, 2], ids=["first", "middle", "last"])
def test_one_of_three_buffer_files_gone_stores_every_event_once(
        app, api, svc, transport, clock, engine, monkeypatch, gone):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2, 3])
    assert len(keys) == 3
    store_of(svc).delete(keys[gone])
    run(svc, clock)
    there = ["uuid-%d" % number for number in (1, 2, 3) if number != gone + 1]
    assert stored(app) == there  # the files that are there are indexed, once
    assert keys[gone] in said(api, connection_id)
    assert health_of(api, connection_id)["status"] != "healthy"
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3"]
    assert clean(svc, connection_id)["events_total"] == 3
    assert health_of(api, connection_id)["status"] == "healthy"


def test_the_cursor_ends_where_a_poll_without_a_loss_ends(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2, 3])
    wanted = svc.state.get(connection_id)["pending"]["cursor"]
    store_of(svc).delete(keys[1])
    run(svc, clock)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3"]
    assert clean(svc, connection_id)["cursor"]["value"] == wanted


# -- a file that was indexed, or indexed in part, before it went ------------------------

def test_a_file_gone_after_it_was_indexed_is_not_missed(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    runner_of(svc, connection_id).batch_events = 1
    left = accept(engine, monkeypatch, 1)
    run(svc, clock)  # the first file is indexed, then the engine goes down
    assert stored(app) == ["uuid-1"]
    assert "cursor" not in svc.state.get(connection_id)
    store_of(svc).delete(keys[0])
    left[0] = 1000
    run(svc, clock)
    # Nothing of the poll was missing: the vendor was not asked for it again.
    assert stored(app) == ["uuid-1", "uuid-2"]
    assert clean(svc, connection_id)["events_total"] == 2
    assert health_of(api, connection_id)["status"] == "healthy"
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]


@pytest.mark.parametrize("gone", [False, True], ids=["files-there", "files-gone"])
def test_a_stop_between_indexed_and_the_cursor_indexes_nothing_twice(
        app, api, svc, transport, clock, engine, monkeypatch, gone):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    dying = [True]
    real = running.Worker._poll_indexed

    def dies(self, *args, **kwargs):
        done = real(self, *args, **kwargs)
        if dying[0]:
            raise RuntimeError("the process stopped here")
        return done

    monkeypatch.setattr(running.Worker, "_poll_indexed", dies)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    state = svc.state.get(connection_id)
    assert "cursor" not in state and state["pending"]["keys"] == keys
    dying[0] = False
    if gone:
        for key in keys:
            store_of(svc).delete(key)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    clean(svc, connection_id)
    assert health_of(api, connection_id)["status"] == "healthy"
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]


def test_a_file_gone_after_a_part_of_it_was_indexed_goes_on_where_it_stopped(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 2)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2, 3, 4])
    assert len(keys) == 2
    runner_of(svc, connection_id).batch_events = 1
    left = accept(engine, monkeypatch, 1)
    run(svc, clock)  # one event of the first file is indexed, then the engine is down
    assert stored(app) == ["uuid-1"]
    store_of(svc).delete(keys[0])
    left[0] = 1000
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-3", "uuid-4"]
    message = said(api, connection_id)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3", "uuid-4"]
    assert keys[0] in message and "asked for again" in message
    assert "not stored twice" in message
    assert clean(svc, connection_id)["events_total"] == 4
    assert health_of(api, connection_id)["status"] == "healthy"
    # The file is in the store again, with the events it held.
    lines = gzip.decompress(read(svc, keys[0])).decode("utf-8").splitlines()
    assert [json.loads(line)["uuid"] for line in lines] == ["uuid-1", "uuid-2"]


def test_a_file_written_again_with_the_same_events_goes_on_where_it_stopped(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 2)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    assert len(keys) == 1
    runner_of(svc, connection_id).batch_events = 1
    left = accept(engine, monkeypatch, 1)
    run(svc, clock)
    assert stored(app) == ["uuid-1"]
    # The store is restored from a copy: the same bytes, another version of the file.
    data = read(svc, keys[0])
    store_of(svc).delete(keys[0])
    store_of(svc).put(keys[0], data)
    left[0] = 1000
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    assert clean(svc, connection_id)["events_total"] == 2
    assert len(transport.requests) == 2  # the first poll and the one after it


# -- a file that cannot be read to its end ----------------------------------------------

@pytest.mark.parametrize("cut", ["empty", "short", "other"])
def test_a_file_that_is_cut_short_is_asked_for_again(
        app, api, svc, transport, clock, engine, monkeypatch, cut):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    data = read(svc, keys[0])
    broken = {"empty": b"", "short": data[:len(data) // 2],
              "other": gzip.compress(b'{"uuid": "uuid-9"}\n')}[cut]
    store_of(svc).put(keys[0], broken)
    run(svc, clock)
    assert stored(app) == ["uuid-2"]
    message = said(api, connection_id)
    assert health_of(api, connection_id)["status"] != "healthy"
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    assert keys[0] in message and "asked for again" in message
    assert "cannot be read to its end" in message
    assert clean(svc, connection_id)["events_total"] == 2
    assert health_of(api, connection_id)["status"] == "healthy"


def test_a_file_that_was_written_short_is_not_given_up_as_read(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    data = read(svc, keys[0])
    store_of(svc).put(keys[0], data[:len(data) // 2])
    etag = [info.etag for info in store_of(svc).list(keys[0])][0]

    def as_written(state):  # the poll wrote the file like this
        for item in state["pending"].get("files") or []:
            if item["key"] == keys[0]:
                item["etag"] = etag

    svc.state.mutate(connection_id, as_written)
    for _ in range(8):
        run(svc, clock)
        if stored(app) == ["uuid-1", "uuid-2"]:
            break
    assert stored(app) == ["uuid-1", "uuid-2"]
    assert clean(svc, connection_id)["events_total"] == 2
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    # The run is fine again, and the file that could not be read is still counted.
    health = health_of(api, connection_id)
    assert health["errors"]["last_error"] is None
    assert health["quality"]["failed_objects_24h"] == 1


def test_a_file_that_holds_what_was_written_and_fails_is_given_up_not_asked_again(
        app, api, svc, transport, clock, engine, monkeypatch):
    from trailgrep.ingest import runner as ingesting
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    real = ingesting.process_object

    def fails(store, info, plan, **kwargs):  # a step that fails on its event
        if info.key == keys[0]:
            raise ingesting.ObjectError("cannot read %s: a step failed" % (info.key,))
        return real(store, info, plan, **kwargs)

    monkeypatch.setattr(ingesting, "process_object", fails)
    for _ in range(6):
        run(svc, clock)
    # The vendor's answer would end the same, so it is not asked for that file again:
    # the file is given up and counted, and the position moves on.
    assert stored(app) == ["uuid-2"]
    clean(svc, connection_id)
    health = health_of(api, connection_id)
    assert health["errors"]["last_error"] is None
    assert health["quality"]["failed_objects_24h"] == 1


# -- a recovery that fails itself -------------------------------------------------------

def test_a_vendor_that_fails_when_asked_again_is_asked_once_more(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    store_of(svc).delete(keys[0])
    run(svc, clock)
    assert stored(app) == ["uuid-2"]
    transport.add(401, {"errorCode": "E0000011", "errorSummary": "Invalid token provided"})
    run(svc, clock)
    assert stored(app) == ["uuid-2"]
    assert "cursor" not in svc.state.get(connection_id)
    assert last_error(api, connection_id)["kind"] == "auth"
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    assert clean(svc, connection_id)["events_total"] == 2


def test_an_engine_that_is_down_when_the_answer_comes_takes_it_later(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    store_of(svc).delete(keys[0])
    run(svc, clock)
    engine.down = True
    run(svc, clock)
    assert stored(app) == ["uuid-2"]
    state = svc.state.get(connection_id)
    assert "cursor" not in state
    engine.down = False
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    assert len(state["pending"]["keys"]) == 1  # only the event that was missing
    assert clean(svc, connection_id)["events_total"] == 2


def test_a_second_loss_while_the_first_is_made_good_stores_every_event_once(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2, 3])
    store_of(svc).delete(keys[0])
    run(svc, clock)
    assert stored(app) == ["uuid-2", "uuid-3"]
    engine.down = True
    run(svc, clock)  # the vendor answers; the engine does not take the event
    again = svc.state.get(connection_id)["pending"]["keys"]
    for key in again:  # and the file of that answer is lost as well
        store_of(svc).delete(key)
    engine.down = False
    run(svc, clock)
    assert stored(app) == ["uuid-2", "uuid-3"]
    assert again[0] in said(api, connection_id)
    assert "cursor" not in svc.state.get(connection_id)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3"]
    assert len(again) == 1 and again[0] not in keys
    assert clean(svc, connection_id)["events_total"] == 3
    assert health_of(api, connection_id)["status"] == "healthy"


# -- a vendor that does not answer the same again ---------------------------------------

def test_a_vendor_that_answers_in_two_parts_stores_every_event_once(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2, 3])
    store_of(svc).delete(keys[0])
    run(svc, clock)
    assert stored(app) == ["uuid-2", "uuid-3"]
    transport.add(200, batch(1, 2))  # asked again, it answers a part
    transport.add(200, batch(2, 3, 4))  # and the rest with the poll after it
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3"]
    assert "refetch" in svc.state.get(connection_id)  # uuid-3 has not come yet
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3", "uuid-4"]
    assert clean(svc, connection_id)["events_total"] == 4


def test_a_vendor_that_cannot_serve_the_lost_events_any_more_is_said_so(
        app, api, svc, transport, clock, engine, monkeypatch):
    monkeypatch.setattr(running, "REFETCH_POLLS", 2, raising=False)
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    store_of(svc).delete(keys[0])
    run(svc, clock)
    assert stored(app) == ["uuid-2"]
    transport.quiet(batch(3))  # what it had before that is not served any more
    run(svc, clock)
    assert stored(app) == ["uuid-2", "uuid-3"]
    waiting = svc.state.get(connection_id)
    assert waiting["cursor"]["value"] is not None
    assert health_of(api, connection_id)["status"] == "healthy"
    run(svc, clock)
    message = said(api, connection_id)
    assert "1 events" in message and "not indexed" in message
    assert health_of(api, connection_id)["status"] != "healthy"
    assert stored(app) == ["uuid-2", "uuid-3"]
    assert waiting["refetch"]["polls"] == 1
    clean(svc, connection_id)
    run(svc, clock)
    assert health_of(api, connection_id)["status"] == "healthy"
    assert stored(app) == ["uuid-2", "uuid-3"]


def test_a_part_of_a_partly_indexed_file_is_not_taken_for_the_whole(
        app, api, svc, transport, clock, engine, monkeypatch):
    monkeypatch.setattr(running, "REFETCH_POLLS", 2, raising=False)
    per_file(monkeypatch, 2)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2, 3, 4])
    runner_of(svc, connection_id).batch_events = 1
    left = accept(engine, monkeypatch, 1)
    run(svc, clock)
    assert stored(app) == ["uuid-1"]
    store_of(svc).delete(keys[0])
    left[0] = 1000
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-3", "uuid-4"]
    transport.add(200, batch(2, 3, 4))  # a part of the lost file: uuid-1 is missing
    run(svc, clock)
    # Nothing of that answer is used: the whole file may come with the next one.
    assert stored(app) == ["uuid-1", "uuid-3", "uuid-4"]
    assert "only a part" in said(api, connection_id)
    assert "cursor" not in svc.state.get(connection_id)
    run(svc, clock)  # it does: the vendor answers all four again
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3", "uuid-4"]
    assert clean(svc, connection_id)["events_total"] == 4


def test_a_partly_indexed_file_the_vendor_never_sends_whole_is_said_so(
        app, api, svc, transport, clock, engine, monkeypatch):
    monkeypatch.setattr(running, "REFETCH_POLLS", 2, raising=False)
    per_file(monkeypatch, 2)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2, 3, 4])
    runner_of(svc, connection_id).batch_events = 1
    left = accept(engine, monkeypatch, 1)
    run(svc, clock)
    store_of(svc).delete(keys[0])
    left[0] = 1000
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-3", "uuid-4"]
    transport.quiet(batch(2, 3, 4))  # uuid-1 is not served any more
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-3", "uuid-4"]
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3", "uuid-4"]
    assert "stored twice" in said(api, connection_id)
    assert health_of(api, connection_id)["status"] != "healthy"
    clean(svc, connection_id)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3", "uuid-4"]
    assert health_of(api, connection_id)["status"] == "healthy"


# -- a poll that was saved before the files were written down ---------------------------

def without_files(svc, connection_id):
    def change(state):
        state["pending"].pop("files", None)
    svc.state.mutate(connection_id, change)


def test_a_poll_saved_by_an_earlier_version_is_indexed(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    without_files(svc, connection_id)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2"]
    assert clean(svc, connection_id)["events_total"] == 2
    assert len(transport.requests) == 2


def test_a_poll_saved_by_an_earlier_version_with_a_file_gone_stores_every_event_once(
        app, api, svc, transport, clock, engine, monkeypatch):
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2, 3])
    without_files(svc, connection_id)
    store_of(svc).delete(keys[1])
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-3"]
    assert keys[1] in said(api, connection_id)
    run(svc, clock)
    assert stored(app) == ["uuid-1", "uuid-2", "uuid-3"]
    assert clean(svc, connection_id)["events_total"] == 3


# -- the parts ---------------------------------------------------------------------------

def test_the_runs_a_missing_pushed_file_is_looked_for_can_be_set(monkeypatch):
    name = "TRAILGREP_CONNECTIONS_GONE_ATTEMPTS"
    monkeypatch.delenv(name, raising=False)
    assert running._gone_attempts() == 3 == running.GONE_ATTEMPTS
    for text, wanted in [("7", 7), (" 12 ", 12), ("1", 1), ("0", 3), ("-4", 3),
                         ("many", 3), ("2.5", 3), ("", 3), ("5000", 1000)]:
        monkeypatch.setenv(name, text)
        assert running._gone_attempts() == wanted, text


def test_the_polls_a_lost_event_is_waited_for_can_be_set(monkeypatch):
    name = "TRAILGREP_CONNECTIONS_REFETCH_POLLS"
    monkeypatch.delenv(name, raising=False)
    assert running._refetch_polls() == 5 == running.REFETCH_POLLS
    for text, wanted in [("7", 7), (" 12 ", 12), ("1", 1), ("0", 5), ("-4", 5),
                         ("many", 5), ("2.5", 5), ("", 5), ("5000", 1000), ("1000", 1000)]:
        monkeypatch.setenv(name, text)
        assert running._refetch_polls() == wanted, text
    # The other number is read by itself: neither takes the value of the other.
    monkeypatch.setenv("TRAILGREP_CONNECTIONS_GONE_ATTEMPTS", "9")
    monkeypatch.setenv(name, "4")
    assert (running._gone_attempts(), running._refetch_polls()) == (9, 4)


@pytest.mark.parametrize("polls", [1, 3])
def test_a_lost_event_is_waited_for_over_as_many_polls_as_are_set(
        app, api, svc, transport, clock, engine, monkeypatch, polls):
    monkeypatch.setattr(running, "REFETCH_POLLS", polls)
    per_file(monkeypatch, 1)
    connection_id, keys = waiting_poll(api, svc, transport, clock, engine, [1, 2])
    store_of(svc).delete(keys[0])
    run(svc, clock)                        # the poll is forgotten and asked for again
    assert svc.state.get(connection_id)["refetch"]["polls"] == polls
    transport.quiet([])                    # the vendor does not send the event again
    for number in range(1, polls):
        run(svc, clock)
        assert said(api, connection_id) == "", number
        assert svc.state.get(connection_id)["refetch"]["polls"] == polls - number
    run(svc, clock)                        # the last poll that waits for it
    assert "1 events" in said(api, connection_id) and "not indexed" in said(api, connection_id)
    assert "refetch" not in svc.state.get(connection_id)
    assert stored(app) == ["uuid-2"]


def test_an_answer_gives_each_event_once():
    from trailgrep.connections.runtime import (
        Answer, event_id, not_among, pack_ids, unpack_ids)
    one, two, three = batch(1, 2, 3)
    answer = Answer([one, two, dict(reversed(list(one.items()))), three])
    ids = [event_id(event) for event in (one, two, three)]
    assert event_id(dict(reversed(list(one.items())))) == ids[0]
    assert unpack_ids(pack_ids(ids)) == ids
    assert unpack_ids("not base64!") == [] and unpack_ids(None) == []
    assert unpack_ids(pack_ids(ids)[:-4] + "AAA=") == []  # not whole ids
    assert answer.take([ids[2], event_id(okta_event(9))]) is None  # nothing is taken
    assert answer.take([ids[1], ids[0]]) == [two, one]
    assert answer.drop([ids[1], ids[0], ids[0]]) == [ids[1], ids[0]]
    events, left = answer.rest()
    assert events == [three] and left == [ids[2]]
    assert not_among([ids[0], ids[0], ids[1]], [ids[0], ids[2]]) == [ids[0], ids[1]]


def test_a_buffer_file_written_again_holds_the_same_events(svc):
    from trailgrep.connections.runtime import buffer_ids, buffer_payload, event_id
    events = batch(1, 2, 3)
    store = store_of(svc)
    store.put("collect/example/again.ndjson.gz", buffer_payload(events))
    assert buffer_ids(store, "collect/example/again.ndjson.gz") == [
        event_id(event) for event in events]
    assert buffer_ids(store, "collect/example/none.ndjson.gz") is None
    store.put("collect/example/short.ndjson.gz", buffer_payload(events)[:40])
    assert buffer_ids(store, "collect/example/short.ndjson.gz") is None
    store.put("collect/example/empty.ndjson.gz", b"")
    assert buffer_ids(store, "collect/example/empty.ndjson.gz") is None
