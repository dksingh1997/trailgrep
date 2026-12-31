"""What a collector sends through the Splunk HEC door when it has not parsed the line.

Two things a tail-and-forward collector does by default went wrong without an error:
it stamps every event with the time it read the line, and it sends the line as text.
The time of the envelope must not replace the time the event carries, and a line that
is a JSON object must reach a source type that reads JSON as fields, not as one string.
"""

import json

import pytest

from connections_conftest import NOW
from trailgrep.connections.push import line_reader, open_lines
from trailgrep.connections.receivers import (PushRejected, json_line, parse_hec_events,
                                             parse_hec_raw, parse_json_events)
from trailgrep.sources import get_source

READ_AT = NOW - 5                      # when the collector read the line
OWN_TIME = "2026-12-20T09:00:00Z"      # when the event happened, three hours earlier


def push_connection(api, source_id, name=None):
    created = api("POST", "/v1/connections",
                  {"source_type": source_id, "method": "push", "name": name or source_id})
    assert created.status == 201, created.json_body()
    return created.json_body()


def hec(api, connection, path, payload):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    reply = api("POST", path, body=body,
                headers={"Authorization": "Splunk %s" % connection["receiver"]["token"]})
    assert reply.status == 200, reply.json_body()


def indexed(svc, clock, engine, connection):
    svc.tick(clock.advance(10))
    return engine.events(connection["index"])


# -- the time of the event ----------------------------------------------------------------


@pytest.mark.parametrize("field", ["timestamp", "time", "@timestamp", "ts", "eventTime",
                                   "date"])
def test_the_events_own_time_wins_over_the_time_of_the_envelope(field, api, svc, clock,
                                                                engine):
    connection = push_connection(api, "custom:json")
    event = {"user": "alice", field: OWN_TIME}
    hec(api, connection, "/services/collector/event", {"time": READ_AT, "event": event})
    stored = indexed(svc, clock, engine, connection)
    assert len(stored) == 1
    assert stored[0]["_time"] == OWN_TIME
    assert stored[0][field] == OWN_TIME
    if field != "time":                # nothing is added to an event that has its time
        assert "time" not in stored[0]


def test_the_time_of_the_envelope_is_used_when_the_event_has_none(api, svc, clock, engine):
    connection = push_connection(api, "custom:json")
    hec(api, connection, "/services/collector/event",
        {"time": READ_AT, "event": {"user": "alice"}})
    stored = indexed(svc, clock, engine, connection)
    assert [event["_time"] for event in stored] == ["2026-12-20T11:59:55Z"]
    assert stored[0]["time"].startswith("2026-12-20T11:59:55")


def test_the_parser_alone_keeps_its_old_answer_without_a_source_type():
    data = json.dumps({"time": READ_AT, "event": {"@timestamp": OWN_TIME}}).encode("utf-8")
    assert parse_hec_events(data) == [{"@timestamp": OWN_TIME, "hec": {"time": READ_AT},
                                       "time": "2026-12-20T11:59:55.000Z"}]
    assert parse_hec_events(json.dumps({"event": "{\"a\": 1}"}).encode("utf-8")) \
        == [{"message": "{\"a\": 1}"}]
    assert parse_hec_raw(b"{\"a\": 1}\n", {}) == [{"message": "{\"a\": 1}"}]


# Nested deeper than the JSON decoder goes: it takes a hostile sender to write one, and
# the answer to it is "this request is wrong", not an error of the server.
TOO_DEEP = '{"a": ' + "[" * 3000 + "]" * 3000 + "}"


def test_a_hec_event_nested_too_deep_is_refused_as_invalid_data():
    with pytest.raises(PushRejected) as refused:
        parse_hec_events(('{"event": {"n": 1}}{"event": %s}' % TOO_DEEP).encode("utf-8"))
    assert (refused.value.status, refused.value.code) == (400, "invalid_request")
    assert refused.value.hec == {"text": "Invalid data format", "code": 6,
                                 "invalid-event-number": 1}


def test_a_json_item_nested_too_deep_is_one_refused_item_among_the_others():
    told = []
    body = ('{"n": 1}\n' + TOO_DEEP + '\n{"n": 2}\n').encode("utf-8")
    records, errors, received = parse_json_events(body, told)
    assert records == [{"n": 1}, {"n": 2}] and received == 3
    assert errors == [{"item": 2, "error": "not valid JSON"}]
    assert [(item, code, text[:10]) for item, code, text in told] \
        == [(2, "invalid_json", '{"a": [[[[')]
    # Alone in the body it is refused too, and nothing is raised.
    assert parse_json_events(TOO_DEEP.encode("utf-8")) \
        == ([], [{"item": 1, "error": "not valid JSON"}], 1)


# -- a JSON line sent as text -------------------------------------------------------------


@pytest.mark.parametrize("source_id", ["k8s:audit", "suricata:eve", "custom:json"])
def test_a_json_line_sent_as_text_arrives_as_fields(source_id, api, svc, clock, engine):
    connection = push_connection(api, source_id)
    sample = get_source(source_id).samples[0]
    line = json.dumps(sample)
    hec(api, connection, "/services/collector/raw", (line + "\n").encode("utf-8"))
    hec(api, connection, "/services/collector/event", {"time": READ_AT, "event": line})
    stored = indexed(svc, clock, engine, connection)
    assert len(stored) == 2
    direct = push_connection(api, source_id, "as an object")   # the same event, parsed
    hec(api, direct, "/services/collector/event", {"event": sample})
    expected = indexed(svc, clock, engine, direct)[0]
    for event in stored:
        assert "message" not in event or "message" in sample
        assert event["_time"] == expected["_time"]
        assert event.get("ecs") == expected.get("ecs")
        for name, value in expected.items():
            if not name.startswith("_") and name != "hec":
                assert event[name] == value, name


def test_text_stays_text_for_a_source_type_that_reads_lines(api, svc, clock, engine):
    connection = push_connection(api, "syslog:rfc3164")
    sample = get_source("syslog:rfc3164").samples[0]["message"]
    odd = "<13>Dec 20 11:58:00 web-1 app: {\"user\": \"alice\"}"
    hec(api, connection, "/services/collector/raw", (sample + "\n" + odd + "\n").encode())
    hec(api, connection, "/services/collector/event", {"event": "{\"only\": \"json\"}"})
    stored = indexed(svc, clock, engine, connection)
    assert len(stored) == 3
    assert all(isinstance(event["message"], str) for event in stored)
    assert not any("only" in event or "user" in event for event in stored)


def test_only_a_record_that_is_nothing_but_a_line_is_opened():
    source = get_source("custom:json")
    line = "{\"user\": \"alice\"}"
    peer = {"peer": "10.0.0.9"}
    assert open_lines(source, [{"message": line}]) == [{"user": "alice"}]
    assert open_lines(source, [{"message": line, "syslog": peer}]) \
        == [{"user": "alice", "syslog": peer}]
    # A record with fields of its own is the sender's event: it is kept as sent.
    kept = [{"message": line, "host": "web-1"}, {"message": "plain words"},
            {"message": "[1, 2]"}, {"message": "{broken"}, {"message": "{}"},
            {"message": {"already": "an object"}}, {"user": "bob"}]
    assert open_lines(source, [dict(record) for record in kept]) == kept
    # A field the line has itself is not replaced by what the door put beside it.
    assert open_lines(source, [{"message": "{\"syslog\": \"mine\"}", "syslog": peer}]) \
        == [{"syslog": "mine"}]


def test_which_source_types_have_their_lines_opened():
    assert line_reader(get_source("k8s:audit")) is json_line
    assert line_reader(get_source("custom:json")) is json_line
    for source_id in ("syslog:rfc5424", "nginx:access", "custom:text", "custom:csv"):
        assert line_reader(get_source(source_id)) is None, source_id
    assert line_reader(None) is None
    assert open_lines(None, [{"message": "{\"a\": 1}"}]) == [{"message": "{\"a\": 1}"}]
