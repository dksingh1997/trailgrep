"""An event that can never be written does not hold a pull or a stream connection.

The answer of a vendor's API, and a record of a stream, is JSON, and JSON may carry
half of a surrogate pair as an escape (`"\\ud83d"`): a text that was cut in the middle
of an emoji, which anybody who can get a string into a log can also send on purpose.
The JSON reader takes it; UTF-8 cannot hold it, so the event cannot be written to a
buffer file, now or on any later try.

A push request leaves such an event out and stores the others. A poll with one such
event failed as a whole, with the same error on every run: its position never moved,
so the connection collected nothing any more, and nothing behind that event either. A
stream stopped at such a record the same way.

Now the event is left out on this side too. It is kept in the connection's rejected
records as `record_not_writable`, the other events of the poll or the read are stored,
and the position moves.
"""

import json

import pytest

from connections_flows import stream_readers
from trailgrep.connections import rejects
from trailgrep.connections import runner as running
from trailgrep.connections.runtime import RecordingBuffer, event_id
from trailgrep.ingest.push import NotWritable, PushBuffer
from trailgrep.objstore import LocalStore
from trailgrep.streams.state import StreamBatch

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}
STREAM = {"source_type": "custom:json", "method": "stream", "name": "App stream",
          "config": {"kind": "kinesis", "stream": "app-logs", "region": "us-east-1",
                     "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                     "secret_access_key": "stream-secret-key-EXAMPLE"}}
#: What the JSON reader makes of `"cut in the middle of an emoji \ud83d"`.
CUT = "cut in the middle of an emoji " + chr(0xD83D)


def okta_event(number, message="User login to Okta"):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:50:00.000Z",
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": message,
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


def stored(app):
    """The ids of the events the engine holds, in order, with every repeat."""
    return sorted(event["uuid"] for event in app.engine.events(INDEX))


def health_of(api, connection_id):
    return api("GET", "/v1/connections/%s/health" % connection_id).json_body()


def said(api, connection_id):
    """What the last run said went wrong; nothing when it went well."""
    error = health_of(api, connection_id)["errors"]["last_error"]
    return (error or {}).get("message") or ""


def kept(api, connection_id):
    """The rejected records of the connection, the oldest first."""
    page = api("GET", "/v1/connections/%s/rejects" % connection_id).json_body()
    return list(reversed(page["items"]))


def pull(api, transport, page):
    """A pull connection whose vendor answers every poll with this page."""
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    transport.quiet(page)
    return made["id"]


# -- a poll ---------------------------------------------------------------------------------


def test_a_poll_with_an_event_that_cannot_be_written_stores_the_others(
        app, api, svc, transport, clock):
    connection_id = pull(api, transport, [okta_event(1), okta_event(2, CUT), okta_event(3)])
    heard = []
    for _ in range(3):
        svc.tick(clock.advance(1000))
        heard.append(said(api, connection_id))
    assert stored(app) == ["uuid-1", "uuid-3"], (
        "the index holds %r; the runs said %r" % (stored(app), heard))
    assert heard == ["", "", ""]
    state = svc.state.get(connection_id)
    assert "pending" not in state and state["cursor"]["value"] is not None
    assert health_of(api, connection_id)["status"] == "healthy"
    # Kept once, though every poll brings it again, and with a text that can be read.
    entry, = kept(api, connection_id)
    assert (entry["reason"], entry["refused_by"], entry["count"]) == (
        "record_not_writable", "buffer", 1)
    assert entry["object"] is None and entry["receiver"] is None
    assert "not fetched from the source again" in entry["replay"]["text"]
    if entry["text"] is not None:
        assert "uuid-2" in entry["text"] and "\\ud83d" in entry["text"]
    view = api("GET", "/v1/connections/%s" % connection_id).json_body()
    assert view["rejects"]["count_24h"] == 1
    assert view["rejects"]["top_reasons"][0]["reason"] == "record_not_writable"


def test_a_poll_of_nothing_but_such_events_moves_the_position(
        app, api, svc, transport, clock):
    connection_id = pull(api, transport, [okta_event(1, CUT), okta_event(2, CUT)])
    svc.tick(clock.advance(1000))
    assert stored(app) == [] and said(api, connection_id) == ""
    state = svc.state.get(connection_id)
    assert "pending" not in state and state["cursor"]["value"] is not None
    assert len(kept(api, connection_id)) == 2
    transport.quiet([okta_event(1, CUT), okta_event(2, CUT), okta_event(3)])
    svc.tick(clock.advance(1000))
    assert stored(app) == ["uuid-3"] and said(api, connection_id) == ""
    assert len(kept(api, connection_id)) == 2


def test_a_value_json_has_no_form_for_is_left_out_the_same_way(
        app, api, svc, transport, clock, monkeypatch):
    """A collector may build an event itself; one it built with a value that cannot
    be written is one event, not a reason to lose the page."""
    connection_id = pull(api, transport, [okta_event(1), okta_event(2), okta_event(3)])
    real = running.Worker._buffer_poll

    def with_a_set(self, record, live, events):
        for event in events:
            if event.get("uuid") == "uuid-2":
                event["groups"] = {"admins"}          # a set: JSON has no form for it
        return real(self, record, live, events)
    monkeypatch.setattr(running.Worker, "_buffer_poll", with_a_set)
    svc.tick(clock.advance(1000))
    assert stored(app) == ["uuid-1", "uuid-3"] and said(api, connection_id) == ""
    entry, = kept(api, connection_id)
    assert entry["reason"] == "record_not_writable"


def test_the_vendor_asked_again_for_a_poll_with_such_an_event_stores_each_event_once(
        app, api, svc, transport, clock, engine):
    """The answer that comes again holds the event again, and every event of it is
    told apart by its id: the one that cannot be written has an id too."""
    connection_id = pull(api, transport, [okta_event(1), okta_event(2, CUT), okta_event(3)])
    engine.down = True
    svc.tick(clock.advance(10))                # buffered; the engine took nothing
    engine.down = False
    key, = svc.state.get(connection_id)["pending"]["keys"]
    svc.clients.system_store().delete(key)
    heard = []
    for _ in range(3):
        svc.tick(clock.advance(1000))
        heard.append(said(api, connection_id))
    assert "asked for again" in heard[0], heard
    assert stored(app) == ["uuid-1", "uuid-3"], (stored(app), heard)
    assert heard[1:] == ["", ""]
    assert len(kept(api, connection_id)) == 1


def test_a_connection_that_keeps_no_text_keeps_none_of_such_an_event(
        app, api, svc, transport, clock):
    made = api("POST", "/v1/connections",
               dict(DRAFT, skip_checks=True, keep_rejects=False)).json_body()
    transport.quiet([okta_event(1), okta_event(2, CUT)])
    svc.tick(clock.advance(1000))
    assert stored(app) == ["uuid-1"]
    entry, = kept(api, made["id"])
    assert (entry["reason"], entry["text"], entry["text_status"]) == (
        "record_not_writable", None, "off")


# -- a stream -------------------------------------------------------------------------------


def numbers(app):
    return sorted(event["n"] for event in app.engine.events("custom-json"))


def test_a_stream_record_that_cannot_be_written_does_not_stop_the_stream(
        app, api, svc, clock):
    stream = stream_readers(svc)
    svc.clients.stream_lister = lambda config: [{"kind": "shard", "name": "shardId-0",
                                                 "open": True}]
    made = api("POST", "/v1/connections", STREAM).json_body()
    events = [{"time": "2026-12-20T11:59:00Z", "user": "alice", "n": 0},
              {"time": "2026-12-20T11:59:01Z", "user": CUT, "n": 1},
              {"time": "2026-12-20T11:59:02Z", "user": "alice", "n": 2}]
    stream.put(StreamBatch(events, {"shardId-0": "100"}))
    heard = []
    for _ in range(2):
        svc.tick(clock.advance(1000))
        heard.append(said(api, made["id"]))
    assert numbers(app) == [0, 2], (numbers(app), heard)
    assert heard == ["", ""]
    assert {"shardId-0": "100"} in stream.readers[-1].committed
    entry, = kept(api, made["id"])
    assert (entry["reason"], entry["refused_by"]) == ("record_not_writable", "buffer")
    assert '"n":1' in entry["text"] and "\\ud83d" in entry["text"]
    # The stream goes on behind it.
    stream.put(StreamBatch([{"time": "2026-12-20T11:59:03Z", "user": "alice", "n": 3}],
                           {"shardId-0": "101"}))
    svc.tick(clock.advance(1000))
    assert numbers(app) == [0, 2, 3] and said(api, made["id"]) == ""
    assert health_of(api, made["id"])["status"] == "healthy"
    assert len(kept(api, made["id"])) == 1


# -- the parts ------------------------------------------------------------------------------


def test_every_event_has_an_id_also_one_that_cannot_be_written():
    plain = {"n": 1, "text": "whole"}
    assert event_id(plain) == event_id({"text": "whole", "n": 1})   # as before
    cut, other = {"n": 1, "text": CUT}, {"n": 2, "text": CUT}
    assert len(event_id(cut)) == len(event_id(plain))
    assert event_id(cut) == event_id(dict(cut)) != event_id(other) != event_id(plain)
    assert len(event_id({"n": {1, 2}})) == len(event_id(plain))      # no form in JSON
    deep = nested = {}
    for _ in range(100000):
        nested["x"] = {}
        nested = nested["x"]
    assert len(event_id(deep)) == len(event_id(plain))               # too deep to write


def test_what_is_kept_of_such_an_event_is_text_that_can_be_written():
    from trailgrep.connections.runtime import unwritable_text
    text = unwritable_text({"n": 1, "text": CUT, "when": {1}})
    assert text.encode("ascii") and json.loads(text)["n"] == 1
    assert "\\ud83d" in text


def test_the_buffer_of_a_stream_refuses_such_an_event_before_it_does_anything(tmp_path):
    store = LocalStore(str(tmp_path / "store"))
    taken = []
    buffer = RecordingBuffer(PushBuffer(store, "buffer", "custom:json", max_bytes=1 << 20,
                                        max_age=365 * 86400.0), taken.append)
    assert buffer.add({"n": 0}) is None
    with pytest.raises(NotWritable):
        buffer.add({"n": 1, "text": CUT})
    assert len(buffer) == 1 and buffer.unrecorded == []
    key = buffer.flush()
    assert taken == [key] and [info.key for info in store.list("buffer/")] == [key]


def test_more_such_events_than_are_kept_with_text_are_counted(app, api, svc, transport,
                                                             clock, monkeypatch):
    monkeypatch.setattr(rejects, "PER_OBJECT", 2)
    page = [okta_event(number, CUT) for number in range(1, 6)] + [okta_event(6)]
    connection_id = pull(api, transport, page)
    svc.tick(clock.advance(1000))
    assert stored(app) == ["uuid-6"]
    found = kept(api, connection_id)
    assert sorted(entry["count"] for entry in found) == [1, 1, 3]
    assert set(entry["reason"] for entry in found) == {"record_not_writable"}
    view = api("GET", "/v1/connections/%s" % connection_id).json_body()
    assert view["rejects"]["count_24h"] == 5
