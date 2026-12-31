"""Turn the bytes of one stream record into events.

A record from Kafka or Kinesis is just bytes. This module accepts the shapes log
pipelines actually send:

- one JSON object: one event;
- a JSON array: one event per element;
- several JSON objects, one per line: one event per line;
- any of those gzip-compressed;
- a CloudWatch Logs subscription payload (gzip JSON with `logEvents`): one event per
  log event;
- anything else: one event per line, with the text in `message`.
"""

from __future__ import annotations

import json
import zlib
from typing import Any, Dict, List

from trailgrep.core import jsondepth, jsonnumber

# A record may not inflate to more than this, so a tiny hostile record cannot fill memory.
MAX_INFLATED_BYTES = 64 * 1024 * 1024
_GZIP_MAGIC = b"\x1f\x8b"


class DecodeError(ValueError):
    """A record cannot be turned into events (corrupt or oversized gzip)."""


def gunzip(data: bytes, limit: int = MAX_INFLATED_BYTES) -> bytes:
    """Inflate gzip data (one or more members), refusing more than `limit` bytes."""
    out = []
    size = 0
    while data:
        inflater = zlib.decompressobj(wbits=31)
        try:
            piece = inflater.decompress(data, limit - size + 1)
        except zlib.error as err:
            raise DecodeError("corrupt gzip data: %s" % (err,))
        size += len(piece)
        if size > limit or inflater.unconsumed_tail:
            raise DecodeError("gzip data inflates to more than %d bytes" % (limit,))
        if not inflater.eof:
            raise DecodeError("gzip data is cut short")
        out.append(piece)
        data = inflater.unused_data
    return b"".join(out)


def json_value(text: str) -> Any:
    """The JSON value in text from outside that is not a record of events: the message
    of a queue that says which object was written.

    It is read under the two rules of a record. A value nested deeper than
    `jsondepth.MAX_DEPTH` is a RecursionError (`jsondepth.TooDeep`), on every Python,
    and a whole number beyond the largest float is null, its digits not read. ValueError
    for text that is not JSON.
    """
    return jsondepth.loads(text, None, jsonnumber.loads)


def _as_event(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        return {"message": value}
    return {"message": json.dumps(value, ensure_ascii=False)}


def cloudwatch_events(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The events in a CloudWatch Logs subscription payload.

    A control message (CloudWatch checking that the destination works) holds no events.
    When a log line is itself a JSON object, the event is that object; otherwise the line
    is kept in `message`. Either way the event gets a `cloudwatch` field with the log
    group, log stream, account, event id and time, and a `timestamp` in milliseconds when
    the log line did not carry its own.
    """
    if payload.get("messageType") != "DATA_MESSAGE":
        return []
    events = []
    for item in payload.get("logEvents") or []:
        if not isinstance(item, dict):
            continue
        message = item.get("message")
        event: Dict[str, Any] = {}
        if isinstance(message, str) and message[:1] == "{":
            try:
                parsed = jsondepth.loads(message, None, jsonnumber.loads)
            except (ValueError, RecursionError):
                # RecursionError: nested deeper than `jsondepth.MAX_DEPTH`, or than the
                # decoder goes. Kept as text, like a line that is not JSON.
                parsed = None
            if isinstance(parsed, dict):
                event = parsed
        if not event:
            event = {"message": message if isinstance(message, str) else json.dumps(message)}
        event.setdefault("timestamp", item.get("timestamp"))
        event.setdefault("cloudwatch", {
            "logGroup": payload.get("logGroup"), "logStream": payload.get("logStream"),
            "owner": payload.get("owner"), "id": item.get("id"),
            "timestamp": item.get("timestamp")})
        events.append(event)
    return events


def _is_cloudwatch(value: Any) -> bool:
    return (isinstance(value, dict) and "messageType" in value
            and ("logEvents" in value or value.get("messageType") == "CONTROL_MESSAGE"))


def decode_payload(data: bytes) -> List[Dict[str, Any]]:
    """Return the events in one record's bytes. Raises DecodeError for corrupt gzip."""
    if data[:2] == _GZIP_MAGIC:
        data = gunzip(data)
    text = data.decode("utf-8", "replace").strip()
    if not text:
        return []
    if text[0] in "{[":
        try:
            value = jsonnumber.loads(text)
        except (ValueError, RecursionError):
            value = None
        # Nested deeper than an event may be (a list may be one level deeper than the
        # events it holds): read line by line, as a payload that is not one JSON value
        # is, and as one deeper than the decoder goes always was.
        if value is not None:
            deepest = jsondepth.MAX_DEPTH + (1 if isinstance(value, list) else 0)
            if jsondepth.brackets(text) > deepest \
                    and jsondepth.is_deep(text, value, 0, None, deepest):
                value = None
        if _is_cloudwatch(value):
            return cloudwatch_events(value)
        if isinstance(value, dict):
            return [value]
        if isinstance(value, list):
            return [_as_event(item) for item in value]
    events = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parsed: Any = line
        if line[0] == "{":
            try:
                parsed = jsondepth.loads(line, None, jsonnumber.loads)
            except (ValueError, RecursionError):
                parsed = line
        events.append(_as_event(parsed))
    return events


__all__ = ["DecodeError", "MAX_INFLATED_BYTES", "cloudwatch_events", "decode_payload", "gunzip",
           "json_value"]
