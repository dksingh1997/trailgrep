"""OTLP/HTTP logs: one event per LogRecord.

    POST /v1/collect/otlp/{receiver_id}/v1/logs
    Content-Type: application/x-protobuf   or   application/json   (each may be gzip)

Two readers, one result. `decode_protobuf` walks the wire format by hand with
`trailgrep.intake.protobuf`; `decode_json` reads the JSON mapping of the same messages.
Both hand each record, with its resource and scope, to `build_event`.

The field numbers are the ones of the published OTLP proto files
(opentelemetry/proto/{logs,common,resource}/v1 and collector/logs/v1):

    ExportLogsServiceRequest   resource_logs=1
    ResourceLogs               resource=1  scope_logs=2  schema_url=3
    Resource                   attributes=1  dropped_attributes_count=2
    ScopeLogs                  scope=1  log_records=2  schema_url=3
    InstrumentationScope       name=1  version=2  attributes=3
    LogRecord                  time_unix_nano=1 (fixed64)  severity_number=2
                               severity_text=3  body=5  attributes=6
                               dropped_attributes_count=7  flags=8 (fixed32)
                               trace_id=9  span_id=10
                               observed_time_unix_nano=11 (fixed64)  event_name=12
    KeyValue                   key=1  value=2
    AnyValue                   string_value=1  bool_value=2  int_value=3
                               double_value=4  array_value=5  kvlist_value=6
                               bytes_value=7
    ArrayValue, KeyValueList   values=1
    ExportLogsServiceResponse  partial_success=1
    ExportLogsPartialSuccess   rejected_log_records=1  error_message=2
    google.rpc.Status          code=1  message=2

The event (see docs/site/ingestion/forwarders/opentelemetry.md):

    time                RFC 3339, from time_unix_nano, else observed_time_unix_nano
    observed_time       RFC 3339, when the record has one
    severity_text       as sent
    severity_number     1 to 24, as sent
    body                a string stays a string; a key-value list becomes an object,
                        an array a list; bytes become base64 text
    attributes          the record's attributes, as an object
    resource            the resource's attributes, as an object
    scope_name, scope_version, scope_attributes
    trace_id, span_id   lower-case hex
    flags, event_name, dropped_attributes_count   when set

A string body is never parsed, even when it looks like JSON: what the sender called a
string stays one.

A record that cannot be used (larger than the per-event limit, nested too deeply, a
malformed id) is counted and reported back as a partial success; the rest of the
request is accepted. Bytes that are not a well-formed request are refused as a whole.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.connections.senders import MAX_BODY_BYTES, MAX_EVENT_BYTES, MAX_EVENTS
from trailgrep.core import digits, jsondepth

from . import door
from . import protobuf as pb
from .errors import DoorRejected

PROTOBUF = "application/x-protobuf"
JSON = "application/json"
_PROTOBUF_TYPES = (PROTOBUF, "application/protobuf", "application/vnd.google.protobuf")
_JSON_TYPES = (JSON,)

#: How deep an AnyValue may nest (arrays and key-value lists inside each other).
MAX_DEPTH = 32
# How deep the JSON of a request may nest before the whole request is refused. It is
# not the limit on an event: an OTLP value takes up to four levels of JSON for one of
# its own (`kvlistValue`, `values`, the entry, its `value`), and a value past
# `MAX_DEPTH` is refused with its record below, as the protobuf form of the same
# request is, while the records beside it are kept. So the request may nest as deep as
# `TRAILGREP_JSON_MAX_DEPTH` can be set at most, which every JSON decoder reads.
JSON_BODY_DEPTH = jsondepth.MOST_MAX_DEPTH
#: How many reasons a partial success spells out.
MAX_NOTES = 3
MAX_ID_BYTES = 64
RETRY_SECONDS = 5

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_LAST_SECOND = 253402300799  # 9999-12-31T23:59:59Z
_HEX = frozenset("0123456789abcdefABCDEF")

_SEVERITY_NAMES = {"SEVERITY_NUMBER_UNSPECIFIED": 0}
for _index, _level in enumerate(("TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL")):
    for _step, _suffix in enumerate(("", "2", "3", "4")):
        _SEVERITY_NAMES["SEVERITY_NUMBER_%s%s" % (_level, _suffix)] = _index * 4 + _step + 1

# HTTP status -> the code of google.rpc.Status that says the same.
_RPC_CODES = {400: 3, 401: 16, 403: 7, 404: 5, 413: 8, 415: 3, 429: 8, 500: 13, 503: 14}


class OtlpError(ValueError):
    """The request as a whole cannot be used. `status` is the HTTP status."""

    def __init__(self, message: str, status: int = 400):
        ValueError.__init__(self, message)
        self.message = message
        self.status = status


class _Rejected(Exception):
    """One record cannot be used; the others still can."""


class Batch(object):
    """What one request held: the events to store and what was turned away."""

    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []
        self.received = 0
        self.rejected = 0
        self.notes: List[str] = []
        self.warning: Optional[str] = None

    def reject(self, why: str) -> None:
        self.rejected += 1
        if why not in self.notes and len(self.notes) < MAX_NOTES:
            self.notes.append(why)

    def message(self) -> str:
        """The sentence a partial success carries, or "" when there is nothing to say."""
        if self.rejected:
            return "%d of %d log records were not accepted: %s." % (
                self.rejected, self.received, "; ".join(self.notes))
        return self.warning or ""


class _Limits(object):
    def __init__(self, max_events: int, max_event_bytes: int):
        self.max_events = max_events
        self.max_event_bytes = max_event_bytes


# -- the event --------------------------------------------------------------------------


def rfc3339(nanos: int) -> Optional[str]:
    """Nanoseconds since 1970 as RFC 3339 in UTC, or None when the value is 0 (not
    set) or past the year 9999. The fraction has as many digits as the value needs, up
    to nine, and is left out when it is zero: the form the ingest pipeline keeps
    timestamps in, so an event reads the same before and after it is stored."""
    seconds, fraction = divmod(int(nanos), 1000000000)
    if nanos <= 0 or seconds > _LAST_SECOND:
        return None
    moment = _EPOCH + timedelta(seconds=seconds)
    digits = ("%09d" % (fraction,)).rstrip("0")
    return moment.strftime("%Y-%m-%dT%H:%M:%S") + ("." + digits if digits else "") + "Z"


def _number(value: float) -> Any:
    """A double as JSON can hold it: NaN and the infinities become their names."""
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    return value


def _hex_id(raw: bytes, what: str) -> Optional[str]:
    if len(raw) > MAX_ID_BYTES:
        raise _Rejected("%s is longer than %d bytes" % (what, MAX_ID_BYTES))
    if not raw or not any(raw):
        return None  # empty or all zero: the record has no such id
    return binascii.hexlify(raw).decode("ascii")


def build_event(resource: Mapping[str, Any], scope: Mapping[str, Any],
                record: Mapping[str, Any]) -> Dict[str, Any]:
    """The flat event for one LogRecord. `resource` is the resource's attributes,
    `scope` holds `name`, `version` and `attributes`, `record` the record's fields
    under their proto names. Only what is set appears in the event."""
    event: Dict[str, Any] = {}
    observed = rfc3339(record.get("observed_time_unix_nano") or 0)
    when = rfc3339(record.get("time_unix_nano") or 0) or observed
    if when:
        event["time"] = when
    if observed:
        event["observed_time"] = observed
    if record.get("severity_text"):
        event["severity_text"] = record["severity_text"]
    if record.get("severity_number"):
        event["severity_number"] = record["severity_number"]
    if record.get("body") is not None:
        event["body"] = record["body"]
    if record.get("attributes"):
        event["attributes"] = record["attributes"]
    if resource:
        event["resource"] = dict(resource)
    if scope.get("name"):
        event["scope_name"] = scope["name"]
    if scope.get("version"):
        event["scope_version"] = scope["version"]
    if scope.get("attributes"):
        event["scope_attributes"] = dict(scope["attributes"])
    for name in ("trace_id", "span_id", "event_name"):
        if record.get(name):
            event[name] = record[name]
    for name in ("flags", "dropped_attributes_count"):
        if record.get(name):
            event[name] = record[name]
    return event


def _keep(batch: Batch, limits: _Limits, resource: Mapping[str, Any],
          scope: Mapping[str, Any], record: Mapping[str, Any]) -> None:
    event = build_event(resource, scope, record)
    if not event:
        raise _Rejected("a log record with nothing in it")
    if len(json.dumps(event, separators=(",", ":"))) > limits.max_event_bytes:
        raise _Rejected("a log record is larger than %d KB"
                        % (limits.max_event_bytes // 1024,))
    batch.events.append(event)


def _count(batch: Batch, limits: _Limits) -> None:
    batch.received += 1
    if batch.received > limits.max_events:
        raise OtlpError("The request holds more than %d log records. Send smaller "
                        "batches (the Collector's batch processor has "
                        "send_batch_max_size)." % (limits.max_events,), 413)


# -- protobuf ---------------------------------------------------------------------------


def _pb_any(data: bytes, span: Tuple[int, int], depth: int) -> Any:
    """An AnyValue as a Python value. The last field set wins, as for any oneof."""
    if depth > MAX_DEPTH:
        raise _Rejected("a value is nested more than %d levels deep" % (MAX_DEPTH,))
    value: Any = None
    for number, wire, item in pb.fields(data, span[0], span[1]):
        if number == 1 and wire == pb.LEN:
            value = pb.text(data, item, "a string value")
        elif number == 2 and wire == pb.VARINT:
            value = bool(item)
        elif number == 3 and wire == pb.VARINT:
            value = pb.int64(item)
        elif number == 4 and wire == pb.I64:
            value = _number(pb.double(item))
        elif number == 5 and wire == pb.LEN:
            value = [_pb_any(data, inner, depth + 1)
                     for inner_number, inner_wire, inner in pb.fields(data, item[0], item[1])
                     if inner_number == 1 and inner_wire == pb.LEN]
        elif number == 6 and wire == pb.LEN:
            value = _pb_attributes(data, [inner for inner_number, inner_wire, inner
                                          in pb.fields(data, item[0], item[1])
                                          if inner_number == 1 and inner_wire == pb.LEN],
                                   depth + 1)
        elif number == 7 and wire == pb.LEN:
            value = base64.b64encode(bytes(data[item[0]:item[1]])).decode("ascii")
    return value


def _pb_attributes(data: bytes, spans: List[Tuple[int, int]], depth: int) -> Dict[str, Any]:
    """KeyValue messages as one object. A key sent twice keeps its last value; a
    KeyValue without a key has nowhere to go and is left out."""
    found: Dict[str, Any] = {}
    for span in spans:
        key = ""
        value: Any = None
        for number, wire, item in pb.fields(data, span[0], span[1]):
            if number == 1 and wire == pb.LEN:
                key = pb.text(data, item, "an attribute key")
            elif number == 2 and wire == pb.LEN:
                value = _pb_any(data, item, depth)
        if key:
            found[key] = value
    return found


def _pb_record(data: bytes, span: Tuple[int, int]) -> Dict[str, Any]:
    record: Dict[str, Any] = {}
    attributes: List[Tuple[int, int]] = []
    for number, wire, item in pb.fields(data, span[0], span[1]):
        if number == 1 and wire == pb.I64:
            record["time_unix_nano"] = item
        elif number == 2 and wire == pb.VARINT:
            record["severity_number"] = pb.int32(item)
        elif number == 3 and wire == pb.LEN:
            record["severity_text"] = pb.text(data, item, "severity_text")
        elif number == 5 and wire == pb.LEN:
            record["body"] = _pb_any(data, item, 1)
        elif number == 6 and wire == pb.LEN:
            attributes.append(item)
        elif number == 7 and wire == pb.VARINT:
            record["dropped_attributes_count"] = item & 0xFFFFFFFF
        elif number == 8 and wire == pb.I32:
            record["flags"] = item
        elif number == 9 and wire == pb.LEN:
            record["trace_id"] = _hex_id(bytes(data[item[0]:item[1]]), "trace_id")
        elif number == 10 and wire == pb.LEN:
            record["span_id"] = _hex_id(bytes(data[item[0]:item[1]]), "span_id")
        elif number == 11 and wire == pb.I64:
            record["observed_time_unix_nano"] = item
        elif number == 12 and wire == pb.LEN:
            record["event_name"] = pb.text(data, item, "event_name")
    if attributes:
        record["attributes"] = _pb_attributes(data, attributes, 1)
    return record


def _pb_scope(data: bytes, span: Tuple[int, int]) -> Dict[str, Any]:
    scope: Dict[str, Any] = {}
    attributes: List[Tuple[int, int]] = []
    for number, wire, item in pb.fields(data, span[0], span[1]):
        if number == 1 and wire == pb.LEN:
            scope["name"] = pb.text(data, item, "the scope name")
        elif number == 2 and wire == pb.LEN:
            scope["version"] = pb.text(data, item, "the scope version")
        elif number == 3 and wire == pb.LEN:
            attributes.append(item)
    if attributes:
        scope["attributes"] = _pb_attributes(data, attributes, 1)
    return scope


def _pb_scope_logs(data: bytes, span: Tuple[int, int], resource: Mapping[str, Any],
                   batch: Batch, limits: _Limits) -> None:
    # Fields may come in any order, so the scope is read before the records use it.
    scope: Dict[str, Any] = {}
    records: List[Tuple[int, int]] = []
    for number, wire, item in pb.fields(data, span[0], span[1]):
        if number == 1 and wire == pb.LEN:
            scope = _pb_scope(data, item)
        elif number == 2 and wire == pb.LEN:
            records.append(item)
    for item in records:
        _count(batch, limits)
        try:
            _keep(batch, limits, resource, scope, _pb_record(data, item))
        except _Rejected as err:
            batch.reject(str(err))


def _pb_resource_logs(data: bytes, span: Tuple[int, int], batch: Batch,
                      limits: _Limits) -> None:
    resource: Dict[str, Any] = {}
    scopes: List[Tuple[int, int]] = []
    for number, wire, item in pb.fields(data, span[0], span[1]):
        if number == 1 and wire == pb.LEN:
            spans = [inner for inner_number, inner_wire, inner
                     in pb.fields(data, item[0], item[1])
                     if inner_number == 1 and inner_wire == pb.LEN]
            try:
                resource = _pb_attributes(data, spans, 1)
            except _Rejected as err:
                raise OtlpError("The resource attributes cannot be used: %s." % (err,))
        elif number == 2 and wire == pb.LEN:
            scopes.append(item)
    for item in scopes:
        _pb_scope_logs(data, item, resource, batch, limits)


def decode_protobuf(data: bytes, max_events: int = MAX_EVENTS,
                    max_event_bytes: int = MAX_EVENT_BYTES) -> Batch:
    """The events of a binary `ExportLogsServiceRequest`. Raises `OtlpError` when the
    bytes are not one, or hold too many records."""
    batch = Batch()
    limits = _Limits(max_events, max_event_bytes)
    try:
        for number, wire, item in pb.fields(data):
            if number == 1 and wire == pb.LEN:
                _pb_resource_logs(data, item, batch, limits)
    except pb.ProtobufError as err:
        raise OtlpError("The body is not a well-formed ExportLogsServiceRequest: %s. "
                        "Send protobuf with Content-Type application/x-protobuf, or JSON "
                        "with Content-Type application/json." % (err,))
    except _Rejected as err:
        raise OtlpError("The request cannot be used: %s." % (err,))
    except RecursionError:
        raise OtlpError("The request is nested too deeply to read.")
    return batch


# -- JSON -------------------------------------------------------------------------------


def _pick(source: Mapping[str, Any], camel: str, snake: str) -> Any:
    """A field under its JSON name or its proto name; parsers must accept both."""
    if camel in source:
        return source[camel]
    return source.get(snake)


def _json_int(value: Any, what: str, bits: int = 64, signed: bool = False) -> int:
    """A 64-bit number, which JSON carries as a number or as decimal text."""
    number: Optional[int] = None
    if isinstance(value, bool):
        number = None
    elif isinstance(value, int):
        number = value
    elif isinstance(value, float):
        if math.isfinite(value) and value == int(value):
            number = int(value)
    elif isinstance(value, str):
        try:
            # `whole`: text of more digits than a number has is refused unread. A
            # request has room for a million, and reading them takes seconds.
            number = digits.whole(value)
        except ValueError:
            number = None
    low, high = (-(1 << (bits - 1)), (1 << (bits - 1)) - 1) if signed else (0, (1 << bits) - 1)
    if number is None or not low <= number <= high:
        raise _Rejected("%s is not a whole number in range" % (what,))
    return number


def _json_id(value: Any, what: str, size: int) -> Optional[str]:
    """A trace or span id. OTLP/JSON writes them as hex; base64 of the right length,
    which some senders write, is read too."""
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise _Rejected("%s is not text" % (what,))
    if len(value) <= 2 * MAX_ID_BYTES and len(value) % 2 == 0 and all(
            char in _HEX for char in value):
        return _hex_id(binascii.unhexlify(value), what)
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeError):
        raw = b""
    if len(raw) != size:
        raise _Rejected("%s is not hex" % (what,))
    return _hex_id(raw, what)


def _json_any(value: Any, depth: int) -> Any:
    if depth > MAX_DEPTH:
        raise _Rejected("a value is nested more than %d levels deep" % (MAX_DEPTH,))
    if value is None:
        return None
    if not isinstance(value, dict):
        raise _Rejected("a value is not an AnyValue object such as "
                        "{\"stringValue\": \"...\"}")
    found: Any = None
    for camel, snake in (("stringValue", "string_value"), ("boolValue", "bool_value"),
                         ("intValue", "int_value"), ("doubleValue", "double_value"),
                         ("arrayValue", "array_value"), ("kvlistValue", "kvlist_value"),
                         ("bytesValue", "bytes_value")):
        inner = _pick(value, camel, snake)
        if inner is None:
            continue
        if camel == "stringValue":
            if not isinstance(inner, str):
                raise _Rejected("stringValue is not text")
            found = inner
        elif camel == "boolValue":
            if not isinstance(inner, bool):
                raise _Rejected("boolValue is not true or false")
            found = inner
        elif camel == "intValue":
            found = _json_int(inner, "intValue", signed=True)
        elif camel == "doubleValue":
            found = _json_double(inner)
        elif camel == "arrayValue":
            items = _values(inner, "arrayValue")
            found = [_json_any(item, depth + 1) for item in items]
        elif camel == "kvlistValue":
            found = _json_attributes(_values(inner, "kvlistValue"), depth + 1)
        else:
            if not isinstance(inner, str):
                raise _Rejected("bytesValue is not base64 text")
            found = inner
    return found


def _json_double(value: Any) -> Any:
    if isinstance(value, bool):
        raise _Rejected("doubleValue is not a number")
    if isinstance(value, (int, float)):
        try:
            return _number(float(value))
        except OverflowError:
            # A whole number beyond the largest double: infinite, as `1e999` is.
            return "Infinity" if value > 0 else "-Infinity"
    if isinstance(value, str):
        if value in ("NaN", "Infinity", "-Infinity"):
            return value
        try:
            return _number(float(value))
        except ValueError:
            pass
    raise _Rejected("doubleValue is not a number")


def _values(holder: Any, what: str) -> List[Any]:
    if not isinstance(holder, dict):
        raise _Rejected("%s is not an object with `values`" % (what,))
    values = holder.get("values")
    if values is None:
        return []
    if not isinstance(values, list):
        raise _Rejected("%s.values is not a list" % (what,))
    return values


def _json_attributes(items: Any, depth: int) -> Dict[str, Any]:
    if items is None:
        return {}
    if not isinstance(items, list):
        raise _Rejected("attributes is not a list of {\"key\", \"value\"} objects")
    found: Dict[str, Any] = {}
    for item in items:
        if not isinstance(item, dict):
            raise _Rejected("an attribute is not a {\"key\", \"value\"} object")
        key = item.get("key")
        if not isinstance(key, str):
            raise _Rejected("an attribute key is not text")
        if key:
            found[key] = _json_any(item.get("value"), depth)
    return found


def _json_record(item: Any) -> Dict[str, Any]:
    if not isinstance(item, dict):
        raise _Rejected("a log record is not a JSON object")
    record: Dict[str, Any] = {}
    for name, camel in (("time_unix_nano", "timeUnixNano"),
                        ("observed_time_unix_nano", "observedTimeUnixNano")):
        value = _pick(item, camel, name)
        if value is not None:
            record[name] = _json_int(value, camel)
    severity = _pick(item, "severityNumber", "severity_number")
    if isinstance(severity, str) and severity in _SEVERITY_NAMES:
        severity = _SEVERITY_NAMES[severity]
    if severity is not None:
        record["severity_number"] = _json_int(severity, "severityNumber", 32, signed=True)
    for name, camel in (("severity_text", "severityText"), ("event_name", "eventName")):
        value = _pick(item, camel, name)
        if value is not None:
            if not isinstance(value, str):
                raise _Rejected("%s is not text" % (camel,))
            record[name] = value
    body = item.get("body")
    if body is not None:
        record["body"] = _json_any(body, 1)
    attributes = _json_attributes(item.get("attributes"), 1)
    if attributes:
        record["attributes"] = attributes
    for name, camel in (("dropped_attributes_count", "droppedAttributesCount"),
                        ("flags", "flags")):
        value = _pick(item, camel, name)
        if value is not None:
            record[name] = _json_int(value, camel, 32)
    record["trace_id"] = _json_id(_pick(item, "traceId", "trace_id"), "traceId", 16)
    record["span_id"] = _json_id(_pick(item, "spanId", "span_id"), "spanId", 8)
    return record


def _list(holder: Mapping[str, Any], camel: str, snake: str, where: str) -> List[Any]:
    found = _pick(holder, camel, snake)
    if found is None:
        return []
    if not isinstance(found, list):
        raise OtlpError("`%s` in %s must be a list." % (camel, where))
    return found


def _object(value: Any, what: str) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise OtlpError("`%s` must be a JSON object." % (what,))
    return value


def decode_json(data: bytes, max_events: int = MAX_EVENTS,
                max_event_bytes: int = MAX_EVENT_BYTES) -> Batch:
    """The events of an `ExportLogsServiceRequest` written as JSON."""
    batch = Batch()
    limits = _Limits(max_events, max_event_bytes)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise OtlpError("The body is not valid UTF-8. Send OTLP/JSON encoded as UTF-8, "
                        "or protobuf with Content-Type application/x-protobuf.")
    try:
        document = jsondepth.loads(text, JSON_BODY_DEPTH) if text.strip() else {}
    except RecursionError:
        raise OtlpError("The JSON body is nested too deeply to read.")
    except ValueError as err:
        raise OtlpError("The JSON body does not parse: %s. Send an OTLP "
                        "ExportLogsServiceRequest: {\"resourceLogs\": [...]}." % (err,))
    if not isinstance(document, dict):
        raise OtlpError("The JSON body must be an object: {\"resourceLogs\": [...]}.")
    groups = _list(document, "resourceLogs", "resource_logs", "the request")
    if document and _pick(document, "resourceLogs", "resource_logs") is None:
        batch.warning = ("The request has no `resourceLogs`, so nothing was stored. This "
                         "endpoint takes OTLP logs: {\"resourceLogs\": [...]}.")
    try:
        for group in groups:
            group = _object(group, "resourceLogs[]")
            holder = _object(group.get("resource"), "resource")
            try:
                resource = _json_attributes(holder.get("attributes"), 1)
            except _Rejected as err:
                raise OtlpError("The resource attributes cannot be used: %s." % (err,))
            for scoped in _list(group, "scopeLogs", "scope_logs", "resourceLogs[]"):
                scoped = _object(scoped, "scopeLogs[]")
                described = _object(scoped.get("scope"), "scope")
                scope: Dict[str, Any] = {}
                try:
                    for name in ("name", "version"):
                        if described.get(name) is not None:
                            if not isinstance(described[name], str):
                                raise _Rejected("the scope %s is not text" % (name,))
                            scope[name] = described[name]
                    scope["attributes"] = _json_attributes(described.get("attributes"), 1)
                except _Rejected as err:
                    raise OtlpError("The scope cannot be used: %s." % (err,))
                for item in _list(scoped, "logRecords", "log_records", "scopeLogs[]"):
                    _count(batch, limits)
                    try:
                        _keep(batch, limits, resource, scope, _json_record(item))
                    except _Rejected as err:
                        batch.reject(str(err))
    except RecursionError:
        raise OtlpError("The JSON body is nested too deeply to read.")
    return batch


# -- replies ----------------------------------------------------------------------------


def success_body(kind: str, rejected: int = 0, message: str = "") -> bytes:
    """An `ExportLogsServiceResponse`: empty for full success, else a partial success
    with how many records were rejected and why."""
    if not rejected and not message:
        return b"{}" if kind == JSON else b""
    if kind == JSON:
        # proto3 JSON writes a 64-bit number as decimal text.
        return json.dumps({"partialSuccess": {"rejectedLogRecords": str(int(rejected)),
                                              "errorMessage": message}},
                          separators=(",", ":")).encode("utf-8")
    partial = b""
    if rejected:
        partial += pb.field_varint(1, int(rejected))
    if message:
        partial += pb.field_text(2, message)
    return pb.field_bytes(1, partial)


def error_body(kind: str, status: int, message: str) -> bytes:
    """A `google.rpc.Status`, which is what an OTLP/HTTP error body is."""
    code = _RPC_CODES.get(status, 2)
    if kind == JSON:
        return json.dumps({"code": code, "message": message},
                          separators=(",", ":")).encode("utf-8")
    return pb.field_varint(1, code) + pb.field_text(2, message)


def content_kind(content_type: Optional[str]) -> Optional[str]:
    """`PROTOBUF` or `JSON` for a Content-Type header, or None when it is neither."""
    kind = (content_type or "").split(";", 1)[0].strip().lower()
    if kind in _PROTOBUF_TYPES:
        return PROTOBUF
    if kind in _JSON_TYPES:
        return JSON
    return None


Reply = Tuple[int, str, bytes, List[Tuple[str, str]]]


def _refuse(kind: str, status: int, message: str, retry_after: Optional[int] = None) -> Reply:
    headers: List[Tuple[str, str]] = []
    if status in (429, 503):
        headers.append(("Retry-After", str(int(retry_after or RETRY_SECONDS))))
    return status, kind, error_body(kind, status, message), headers


def receive(app: Any, headers: Mapping[str, str], body: bytes,
            receiver_id: Optional[str] = None,
            query: Optional[Mapping[str, str]] = None) -> Reply:
    """Handle one export request: `(status, content type, body, headers)`.

    The reply is in the encoding of the request, as OTLP/HTTP asks. A request in
    neither encoding is answered in JSON with 415.
    """
    kind = content_kind(headers.get("content-type"))
    reply_kind = kind or JSON
    try:
        svc, connection, collect = door.authorize(app, headers, receiver_id, query)
        if kind is None:
            return _refuse(JSON, 415, "Send OTLP logs with Content-Type "
                           "application/x-protobuf or application/json. This request "
                           "has neither.")
        data = door.body(headers, body, MAX_BODY_BYTES)
        batch = decode_protobuf(data) if kind == PROTOBUF else decode_json(data)
        if batch.events:
            unwritable: List[int] = []
            door.keep(svc, connection, collect, batch.events, len(data), "otlp", unwritable)
            for _ in unwritable:
                batch.reject("a log record holds %s" % (door.NOT_WRITABLE,))
    except OtlpError as err:
        return _refuse(reply_kind, err.status, err.message)
    except DoorRejected as err:
        return _refuse(reply_kind, err.status, err.message, err.retry_after)
    return 200, reply_kind, success_body(reply_kind, batch.rejected, batch.message()), []


__all__ = ["Batch", "JSON", "MAX_DEPTH", "OtlpError", "PROTOBUF", "build_event",
           "content_kind", "decode_json", "decode_protobuf", "error_body", "receive",
           "rfc3339", "success_body"]
