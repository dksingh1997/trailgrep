"""OTLP logs to events: the protobuf reader, the JSON reader, and what they refuse."""

import base64
import json
import random
import struct

import pytest

from intake_testlib import any_value, export_request, key_value, log_record
from trailgrep.intake import otlp
from trailgrep.intake import protobuf as pb

# 2026-12-20T11:59:50.123456789Z and one second later
T1 = 1797767990123456789
T2 = 1797767991000000000
TRACE = bytes.fromhex("5b8efff798038103d269b633813fc60c")
SPAN = bytes.fromhex("eee19b7ec3c1b174")

FULL = {
    "time": "2026-12-20T11:59:50.123456789Z",
    "observed_time": "2026-12-20T11:59:51Z",
    "severity_text": "WARN",
    "severity_number": 13,
    "body": "disk is 91% full",
    "attributes": {"host.name": "db-1", "disk.used": 91, "ratio": 0.5, "ok": False,
                   "tags": ["a", "b"], "nested": {"k": "v"}},
    "resource": {"service.name": "checkout"},
    "scope_name": "app.logger",
    "scope_version": "2.1",
    "trace_id": TRACE.hex(),
    "span_id": SPAN.hex(),
    "event_name": "disk.pressure",
    "flags": 1,
    "dropped_attributes_count": 2,
}


def full_protobuf():
    record = log_record(time=T1, observed=T2, severity_number=13, severity_text="WARN",
                        body="disk is 91% full", attrs=FULL["attributes"], trace_id=TRACE,
                        span_id=SPAN, flags=1, dropped=2, event_name="disk.pressure")
    return export_request([record], {"service.name": "checkout"}, ("app.logger", "2.1"))


def full_json():
    return {"resourceLogs": [{
        "resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": "checkout"}}]},
        "scopeLogs": [{
            "scope": {"name": "app.logger", "version": "2.1"},
            "logRecords": [{
                "timeUnixNano": str(T1), "observedTimeUnixNano": str(T2),
                "severityNumber": 13, "severityText": "WARN",
                "body": {"stringValue": "disk is 91% full"},
                "attributes": [
                    {"key": "host.name", "value": {"stringValue": "db-1"}},
                    {"key": "disk.used", "value": {"intValue": "91"}},
                    {"key": "ratio", "value": {"doubleValue": 0.5}},
                    {"key": "ok", "value": {"boolValue": False}},
                    {"key": "tags", "value": {"arrayValue": {"values": [
                        {"stringValue": "a"}, {"stringValue": "b"}]}}},
                    {"key": "nested", "value": {"kvlistValue": {"values": [
                        {"key": "k", "value": {"stringValue": "v"}}]}}}],
                "droppedAttributesCount": 2, "flags": 1,
                "traceId": TRACE.hex().upper(), "spanId": SPAN.hex(),
                "eventName": "disk.pressure"}]}]}]}


def events_of(records, **options):
    return otlp.decode_protobuf(export_request(records), **options).events


def json_events(record):
    body = {"resourceLogs": [{"scopeLogs": [{"logRecords": [record]}]}]}
    return otlp.decode_json(json.dumps(body).encode("utf-8"))


# -- the two encodings -------------------------------------------------------------------


def test_protobuf_and_json_give_the_same_event():
    from_protobuf = otlp.decode_protobuf(full_protobuf())
    from_json = otlp.decode_json(json.dumps(full_json()).encode("utf-8"))
    assert from_protobuf.events == [FULL]
    assert from_json.events == [FULL]
    for batch in (from_protobuf, from_json):
        assert (batch.received, batch.rejected, batch.message()) == (1, 0, "")


def test_the_field_numbers_are_the_published_ones():
    """A request written out byte by byte, with the tags as literal numbers, so that a
    wrong field number in the reader cannot hide behind the same mistake in a writer."""
    def ld(tag, payload):
        assert len(payload) < 128
        return bytes([tag, len(payload)]) + payload

    text_value = lambda text: ld(0x0A, text.encode())          # AnyValue.string_value = 1
    pair = lambda key, text: ld(0x0A, key.encode()) + ld(0x12, text_value(text))
    record = (b"\x09" + struct.pack("<Q", T1)                  # time_unix_nano = 1, fixed64
              + b"\x10\x09"                                    # severity_number = 2
              + ld(0x1A, b"INFO")                              # severity_text = 3
              + ld(0x2A, text_value("hello"))                  # body = 5
              + ld(0x32, pair("k", "v"))                       # attributes = 6
              + b"\x38\x03"                                    # dropped_attributes_count = 7
              + b"\x45" + struct.pack("<I", 1)                 # flags = 8, fixed32
              + ld(0x4A, TRACE)                                # trace_id = 9
              + ld(0x52, SPAN)                                 # span_id = 10
              + b"\x59" + struct.pack("<Q", T2)                # observed_time_unix_nano = 11
              + ld(0x62, b"evt"))                              # event_name = 12
    scope = ld(0x0A, b"lib") + ld(0x12, b"1.0")                # name = 1, version = 2
    scope_logs = ld(0x0A, scope) + b"\x12" + pb.varint(len(record)) + record
    resource = ld(0x0A, pair("service.name", "web"))           # Resource.attributes = 1
    resource_logs = ld(0x0A, resource) + b"\x12" + pb.varint(len(scope_logs)) + scope_logs
    request = b"\x0a" + pb.varint(len(resource_logs)) + resource_logs
    assert otlp.decode_protobuf(request).events == [{
        "time": "2026-12-20T11:59:50.123456789Z",
        "observed_time": "2026-12-20T11:59:51Z",
        "severity_number": 9, "severity_text": "INFO", "body": "hello",
        "attributes": {"k": "v"}, "dropped_attributes_count": 3, "flags": 1,
        "trace_id": TRACE.hex(), "span_id": SPAN.hex(), "event_name": "evt",
        "resource": {"service.name": "web"}, "scope_name": "lib", "scope_version": "1.0"}]


def test_json_takes_proto_names_numbers_and_enum_names():
    body = {"resource_logs": [{"scope_logs": [{"log_records": [{
        "time_unix_nano": T1, "observed_time_unix_nano": float(T2),
        "severity_number": "SEVERITY_NUMBER_ERROR2", "severity_text": "ERROR",
        "body": {"string_value": "x"},
        "attributes": [{"key": "n", "value": {"int_value": 5}}],
        "trace_id": base64.b64encode(TRACE).decode(), "span_id": SPAN.hex()}]}]}]}
    (event,) = otlp.decode_json(json.dumps(body).encode("utf-8")).events
    assert event["severity_number"] == 18 and event["attributes"] == {"n": 5}
    assert event["trace_id"] == TRACE.hex() and event["time"].startswith("2026-12-20T11:59:50")


# -- the event ---------------------------------------------------------------------------


def test_a_string_body_stays_a_string_even_when_it_looks_like_json():
    looks_like_json = '{"user": "alice", "action": "login"}'
    assert events_of([log_record(body=looks_like_json)]) == [{"body": looks_like_json}]
    assert json_events({"body": {"stringValue": looks_like_json}}).events == [
        {"body": looks_like_json}]


@pytest.mark.parametrize("body, shown", [
    ({"user": "alice", "n": 3}, {"user": "alice", "n": 3}),
    (["a", 1, True], ["a", 1, True]),
    (42, 42),
    (-7, -7),
    (2.5, 2.5),
    (True, True),
    (b"\x00\x01\xff", "AAH/"),
    ({"deep": {"er": [1, {"x": "y"}]}}, {"deep": {"er": [1, {"x": "y"}]}}),
])
def test_other_bodies_keep_their_shape(body, shown):
    assert events_of([log_record(body=body)]) == [{"body": shown}]


def test_a_record_without_a_body_has_no_body_field():
    assert events_of([log_record(severity_text="INFO")]) == [{"severity_text": "INFO"}]


def test_time_falls_back_to_the_observed_time_and_may_be_absent():
    assert events_of([log_record(observed=T2, body="x")]) == [
        {"time": "2026-12-20T11:59:51Z",
         "observed_time": "2026-12-20T11:59:51Z", "body": "x"}]
    assert events_of([log_record(body="x")]) == [{"body": "x"}]
    # The whole range of the field is a date: 64 bits of nanoseconds end in 2554.
    assert events_of([log_record(time=2 ** 64 - 1, body="x")]) == [
        {"time": "2554-07-21T23:34:33.709551615Z", "body": "x"}]
    assert otlp.rfc3339(1) == "1970-01-01T00:00:00.000000001Z"
    assert otlp.rfc3339(1500000000) == "1970-01-01T00:00:01.5Z"
    assert otlp.rfc3339(2000000000) == "1970-01-01T00:00:02Z"
    assert otlp.rfc3339(0) is None and otlp.rfc3339(10 ** 30) is None


def test_ids_of_zeros_are_no_ids():
    events = events_of([log_record(body="x", trace_id=b"\x00" * 16, span_id=b"\x00" * 8)])
    assert events == [{"body": "x"}]
    assert json_events({"body": {"stringValue": "x"}, "traceId": "0" * 32,
                        "spanId": ""}).events == [{"body": "x"}]


def test_numbers_json_cannot_hold_become_text():
    attrs = {"nan": float("nan"), "up": float("inf"), "down": float("-inf")}
    (event,) = events_of([log_record(attrs=attrs)])
    assert event["attributes"] == {"nan": "NaN", "up": "Infinity", "down": "-Infinity"}
    json.dumps(event, allow_nan=False)
    (event,) = json_events({"attributes": [
        {"key": "a", "value": {"doubleValue": "NaN"}},
        {"key": "b", "value": {"doubleValue": "-Infinity"}},
        {"key": "c", "value": {"doubleValue": "1.5"}}]}).events
    assert event["attributes"] == {"a": "NaN", "b": "-Infinity", "c": 1.5}


def test_unknown_fields_and_any_field_order_are_fine():
    record = pb.field_text(99, "from a newer proto") + log_record(body="kept") \
        + pb.field_varint(200, 7)
    # The scope after its records, the resource after its scopes.
    scope_logs = pb.field_bytes(2, record) + pb.field_bytes(1, pb.field_text(1, "late"))
    resource_logs = pb.field_bytes(2, scope_logs) + pb.field_bytes(
        1, pb.field_bytes(1, key_value("service.name", "web")))
    request = pb.field_bytes(1, resource_logs) + pb.field_varint(50, 1)
    assert otlp.decode_protobuf(request).events == [
        {"body": "kept", "resource": {"service.name": "web"}, "scope_name": "late"}]


def test_a_repeated_key_keeps_its_last_value_and_an_empty_key_is_left_out():
    record = (pb.field_bytes(6, key_value("k", "first")) + pb.field_bytes(6, key_value("", "x"))
              + pb.field_bytes(6, key_value("k", "last")))
    assert events_of([record]) == [{"attributes": {"k": "last"}}]


def test_an_empty_request_is_accepted_with_nothing_in_it():
    for batch in (otlp.decode_protobuf(b""), otlp.decode_json(b""), otlp.decode_json(b"{}"),
                  otlp.decode_json(b'{"resourceLogs": []}')):
        assert (batch.events, batch.rejected, batch.message()) == ([], 0, "")


def test_json_that_is_not_an_export_request_is_answered_with_a_warning():
    batch = otlp.decode_json(b'{"logs": [{"message": "x"}]}')
    assert batch.events == [] and batch.rejected == 0
    assert "resourceLogs" in batch.message()


# -- records that are turned away --------------------------------------------------------


def test_a_record_over_the_size_limit_is_rejected_alone():
    records = [log_record(body="small"), log_record(body="x" * 5000), log_record(body="ok")]
    batch = otlp.decode_protobuf(export_request(records), max_event_bytes=2048)
    assert [event["body"] for event in batch.events] == ["small", "ok"]
    assert (batch.received, batch.rejected) == (3, 1)
    assert batch.message() == "1 of 3 log records were not accepted: a log record is " \
                              "larger than 2 KB."


def test_a_value_nested_too_deeply_rejects_its_record_only():
    deep = "leaf"
    for _ in range(otlp.MAX_DEPTH + 5):
        deep = [deep]
    batch = otlp.decode_protobuf(export_request([log_record(body=deep),
                                                 log_record(body="fine")]))
    assert batch.events == [{"body": "fine"}] and batch.rejected == 1
    assert "nested more than" in batch.message()
    as_json = {"stringValue": "leaf"}
    for _ in range(otlp.MAX_DEPTH + 5):
        as_json = {"arrayValue": {"values": [as_json]}}
    assert json_events({"body": as_json}).rejected == 1


def test_an_empty_record_is_rejected():
    batch = otlp.decode_protobuf(export_request([b"", log_record(body="x")]))
    assert batch.events == [{"body": "x"}] and batch.rejected == 1


@pytest.mark.parametrize("record, why", [
    ("just text", "not a JSON object"),
    ({"body": "bare text"}, "AnyValue"),
    ({"timeUnixNano": "soon"}, "timeUnixNano"),
    ({"timeUnixNano": -5}, "timeUnixNano"),
    ({"timeUnixNano": True}, "timeUnixNano"),
    ({"body": {"intValue": str(2 ** 70)}}, "intValue"),
    ({"body": {"intValue": float("inf")}}, "intValue"),
    ({"body": {"boolValue": "yes"}}, "boolValue"),
    ({"traceId": "not hex at all"}, "traceId"),
    ({"spanId": 12}, "spanId"),
    ({"severityText": 5}, "severityText"),
    ({"attributes": {"k": "v"}}, "attributes"),
    ({"attributes": [{"key": 1, "value": {"stringValue": "x"}}]}, "attribute key"),
    ({"body": {"arrayValue": []}}, "arrayValue"),
])
def test_a_json_record_that_breaks_the_mapping_is_rejected_with_the_reason(record, why):
    batch = json_events(record)
    assert batch.events == [] and batch.rejected == 1
    assert why in batch.message()


def test_more_records_than_the_limit_is_too_large():
    request = export_request([log_record(body="x")] * 6)
    with pytest.raises(otlp.OtlpError) as caught:
        otlp.decode_protobuf(request, max_events=5)
    assert caught.value.status == 413 and "more than 5 log records" in caught.value.message
    body = {"resourceLogs": [{"scopeLogs": [{"logRecords": [{"body": {"stringValue": "x"}}] * 6}]}]}
    with pytest.raises(otlp.OtlpError) as caught:
        otlp.decode_json(json.dumps(body).encode("utf-8"), max_events=5)
    assert caught.value.status == 413


# -- requests that are refused as a whole ------------------------------------------------


@pytest.mark.parametrize("data", [
    b"\x0a\xff\xff\xff\xff\x0f",                      # a length of 4 GB with nothing behind it
    b"\x0a\x05\x12\x03\x12\x10\x09",                  # lengths that run past their parents
    b"\x0b",                                          # a group
    b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",  # an eleven-byte varint
    b"{\"resourceLogs\": []}",                        # JSON sent as protobuf
])
def test_bytes_that_are_not_an_export_request_are_refused(data):
    with pytest.raises(otlp.OtlpError) as caught:
        otlp.decode_protobuf(data)
    assert caught.value.status == 400
    assert "ExportLogsServiceRequest" in caught.value.message


def test_text_fields_that_are_not_utf8_are_refused():
    bad_text = pb.field_bytes(3, b"\xff\xfe")          # severity_text
    with pytest.raises(otlp.OtlpError) as caught:
        otlp.decode_protobuf(export_request([bad_text]))
    assert "UTF-8" in caught.value.message
    bad_body = pb.field_bytes(5, pb.field_bytes(1, b"\xc3\x28"))
    with pytest.raises(otlp.OtlpError):
        otlp.decode_protobuf(export_request([bad_body]))


@pytest.mark.parametrize("data, why", [
    (b"\xff\xfe{}", "UTF-8"),
    (b"{\"resourceLogs\": [", "does not parse"),
    (b"[1, 2]", "must be an object"),
    (b"{\"resourceLogs\": {}}", "must be a list"),
    (b"{\"resourceLogs\": [5]}", "must be a JSON object"),
    (b"{\"resourceLogs\": [{\"scopeLogs\": 1}]}", "must be a list"),
    (b"{\"resourceLogs\": [{\"resource\": []}]}", "must be a JSON object"),
    (b"{\"resourceLogs\": [{\"resource\": {\"attributes\": 3}}]}", "resource attributes"),
    (b"[" * 100000, "nested too deeply"),
])
def test_json_that_is_not_an_export_request_is_refused(data, why):
    with pytest.raises(otlp.OtlpError) as caught:
        otlp.decode_json(data)
    assert caught.value.status == 400 and why in caught.value.message


def test_every_truncation_of_a_request_is_read_or_refused_and_nothing_else():
    request = full_protobuf() + export_request([log_record(body={"a": [1, 2.5, b"x"]})])
    read = refused = 0
    for cut in range(len(request)):
        try:
            otlp.decode_protobuf(request[:cut])
            read += 1
        except otlp.OtlpError:
            refused += 1
    assert read + refused == len(request) and refused > read


def test_damaged_requests_are_read_or_refused_and_nothing_else():
    rng = random.Random(1224)
    request = bytearray(full_protobuf())
    for _ in range(3000):
        damaged = bytearray(request)
        for _ in range(rng.randrange(1, 4)):
            damaged[rng.randrange(len(damaged))] = rng.getrandbits(8)
        try:
            batch = otlp.decode_protobuf(bytes(damaged))
        except otlp.OtlpError:
            continue
        for event in batch.events:
            json.dumps(event, allow_nan=False)
    for _ in range(2000):
        noise = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 64)))
        for decode in (otlp.decode_protobuf, otlp.decode_json):
            try:
                decode(noise)
            except otlp.OtlpError:
                pass


# -- answers -----------------------------------------------------------------------------


def test_success_is_an_empty_response_in_either_encoding():
    assert otlp.success_body(otlp.JSON) == b"{}"
    assert otlp.success_body(otlp.PROTOBUF) == b""


def test_a_partial_success_carries_the_count_and_the_reason():
    as_json = json.loads(otlp.success_body(otlp.JSON, 3, "three were too large"))
    assert as_json == {"partialSuccess": {"rejectedLogRecords": "3",
                                          "errorMessage": "three were too large"}}
    raw = otlp.success_body(otlp.PROTOBUF, 3, "three were too large")
    # ExportLogsServiceResponse.partial_success = 1, then rejected_log_records = 1 and
    # error_message = 2.
    assert raw == b"\x0a\x18" + b"\x08\x03" + b"\x12\x14three were too large"
    # A warning: nothing rejected, but something to say.
    warning = otlp.success_body(otlp.PROTOBUF, 0, "hm")
    assert warning == b"\x0a\x04\x12\x02hm"


def test_an_error_is_a_status_message_in_either_encoding():
    assert json.loads(otlp.error_body(otlp.JSON, 401, "no token")) == {
        "code": 16, "message": "no token"}
    assert otlp.error_body(otlp.PROTOBUF, 400, "bad") == b"\x08\x03\x12\x03bad"
    assert otlp.error_body(otlp.PROTOBUF, 503, "later")[:2] == b"\x08\x0e"


def test_content_types():
    assert otlp.content_kind("application/x-protobuf") == otlp.PROTOBUF
    assert otlp.content_kind("application/protobuf; charset=x") == otlp.PROTOBUF
    assert otlp.content_kind("Application/JSON; charset=utf-8") == otlp.JSON
    assert otlp.content_kind("text/plain") is None and otlp.content_kind(None) is None


def test_the_any_value_helper_matches_literal_bytes():
    assert any_value("hi") == b"\x0a\x02hi"
    assert any_value(True) == b"\x10\x01"
    assert any_value(5) == b"\x18\x05"
    assert any_value(1.5) == b"\x21" + struct.pack("<d", 1.5)
    assert any_value(b"\x01") == b"\x3a\x01\x01"
