"""Reading what a sender posted: the JSON receiver and the Splunk HEC-compatible one.

Pure functions: bytes in, records out. Finding the receiver by its token, buffering and
counting are done by the service.

JSON receiver (`POST /v1/collect/http/{receiver_id}`): the body is one JSON object, a
JSON array of objects, or one JSON object per line. A line that is not a JSON object
is rejected on its own; the rest of the request is accepted.

HEC event receiver (`POST /services/collector/event`): JSON objects one after another,
each `{"event": ..., "time": ..., "host": ..., "source": ..., "sourcetype": ...,
"fields": {...}}`. As with Splunk, one bad event rejects the whole request. An object
`event` becomes the record; a text `event` becomes `{"message": text}`. `fields` are
added where the record has no such key, the HEC metadata is kept under `hec`, and
HEC's `time` becomes the record's `time` when the record has no time of its own.

HEC raw receiver (`POST /services/collector/raw`): every non-empty line is a record
`{"message": line}`.

Two things depend on the source type of the connection, which the caller knows and
hands in as functions. `read_line` opens a line of text that is one JSON object, for a
source type that reads JSON: a collector that tails a file of JSON lines without
parsing them then delivers the event, not a record whose only field is the line.
`own_time` finds the time the source type reads from a record: HEC's `time` is often
the moment the collector read the line, so it must not take the place of a time the
event carries under another name (`@timestamp`, `ts`).
"""

from __future__ import annotations

import json
import zlib
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from trailgrep.core import jsondepth, jsonnumber

from .senders import MAX_BODY_BYTES, MAX_EVENT_BYTES, MAX_EVENTS

GZIP_MAGIC = b"\x1f\x8b"
INFLATE_SLICE = 64 * 1024   # bytes of a gzip body handed to zlib at a time
MAX_ERRORS_SHOWN = 10
MAX_REFUSED_TEXTS = 100   # rejected items of one request whose text is handed on
# A whole number beyond the largest float is null in an event, as in a file that is
# read (`jsonnumber`): one such value fails every sum over its field.
_DECODER = json.JSONDecoder(parse_int=jsonnumber.whole)

# Splunk HEC status codes and texts, as its documentation lists them.
HEC_SUCCESS = {"text": "Success", "code": 0}
HEC_TOKEN_DISABLED = {"text": "Token disabled", "code": 1}
HEC_TOKEN_REQUIRED = {"text": "Token is required", "code": 2}
HEC_INVALID_AUTHORIZATION = {"text": "Invalid authorization", "code": 3}
HEC_INVALID_TOKEN = {"text": "Invalid token", "code": 4}
HEC_NO_DATA = {"text": "No data", "code": 5}
HEC_INVALID_DATA = {"text": "Invalid data format", "code": 6}
HEC_SERVER_BUSY = {"text": "Server is busy", "code": 9}
HEC_EVENT_REQUIRED = {"text": "Event field is required", "code": 12}
HEC_EVENT_BLANK = {"text": "Event field cannot be blank", "code": 13}
HEC_HEALTHY = {"text": "HEC is healthy", "code": 17}
HEC_UNHEALTHY = {"text": "HEC is unhealthy, queues are full", "code": 18}


# Seconds a sender is told to wait (`Retry-After`) when a push is answered 429 or 503: a
# paused connection (by a person or by the monthly budget) or storage that is not there
# just now. The same value the intake endpoints send (`trailgrep.intake.door.RETRY_SECONDS`),
# so one sender sees one pace whichever door it uses.
RETRY_SECONDS = 5
RETRY_STATUSES = (429, 503)


class PushRejected(Exception):
    """A push request that cannot be accepted at all. `body` is what the sender gets.

    `retry_after` is the `Retry-After` header of the answer, in seconds: set for an
    answer that says "send this again later" (429, 503), None for one that says "this
    request is wrong".
    """

    def __init__(self, status: int, code: str, message: str,
                 hec: Optional[Dict[str, Any]] = None, retry_after: Optional[int] = None):
        Exception.__init__(self, message)
        self.status = status
        self.code = code
        self.message = message
        self.hec = hec
        if retry_after is None and status in RETRY_STATUSES:
            retry_after = RETRY_SECONDS
        self.retry_after = retry_after

    def to_dict(self) -> Dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}


def too_large(what: str) -> PushRejected:
    return PushRejected(413, "payload_too_large",
                        "%s Send smaller batches: at most %d MB and %d events per request "
                        "after decompression, and %d KB per event."
                        % (what, MAX_BODY_BYTES // (1024 * 1024), MAX_EVENTS,
                           MAX_EVENT_BYTES // 1024), dict(HEC_SERVER_BUSY))


def decode_body(body: bytes, content_encoding: Optional[str] = None,
                limit: int = MAX_BODY_BYTES) -> bytes:
    """The request body, gunzipped when it is gzip, which its first bytes say.

    The HTTP server has already undone `Content-Encoding: gzip` by the time a handler
    runs, and leaves the header on the request (`trailgrep.server.httpd.read_body`). So
    the header alone does not say what `body` is: behind the server it is the plain
    data, and for a caller that hands over the bytes as they were sent it is still
    gzip. The first two bytes do say it, so they decide, and a body is never inflated
    because of the header alone. A body that is still gzip after that (a `.gz` file
    posted as it is) is inflated here, once.

    Decompression stops at `limit` bytes, so a small request cannot expand without
    bound. Raises `PushRejected` (413 or 400).
    """
    encoding = (content_encoding or "").strip().lower()
    if encoding in ("gzip", "x-gzip") and body[:2] != GZIP_MAGIC:
        encoding = ""   # inflated on the way in, or sent plain under the wrong header
    if body[:2] == GZIP_MAGIC:
        # A gzip body may hold several members. zlib copies what follows the end of a
        # member each time one ends, so the input is fed in slices: a body of very many
        # tiny members then costs no more than its size.
        view, size = memoryview(body), len(body)
        parts = []  # type: List[bytes]
        total = place = 0
        carried = b""
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            while total <= limit:
                if carried:  # what followed the end of the member before this one
                    piece, carried = memoryview(carried), b""
                elif place < size:
                    piece = view[place:place + INFLATE_SLICE]
                    place += INFLATE_SLICE
                else:
                    break
                plain = inflater.decompress(piece, limit + 1 - total)
                total += len(plain)
                if plain:
                    parts.append(plain)
                if inflater.eof:
                    carried = inflater.unused_data
                    if carried or place < size:
                        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
                elif inflater.unconsumed_tail:
                    break  # the output limit was reached inside this slice
        except zlib.error as err:
            raise PushRejected(400, "invalid_request",
                               "The body is marked as gzip but does not decompress: %s. "
                               "Send valid gzip, or remove the Content-Encoding header."
                               % (err,), dict(HEC_INVALID_DATA))
        if total > limit:
            raise too_large("The body is larger than the limit once decompressed.")
        if not inflater.eof:
            raise PushRejected(400, "invalid_request",
                               "The gzip body ends before its data does, so it was cut "
                               "off on the way. Send the request again.",
                               dict(HEC_INVALID_DATA))
        return b"".join(parts)
    if encoding and encoding != "identity":
        raise PushRejected(415, "unsupported_encoding",
                           "Content-Encoding %s is not supported. Send the body as it is, "
                           "or gzip it." % (encoding,), dict(HEC_INVALID_DATA))
    if len(body) > limit:
        raise too_large("The body is larger than the limit.")
    return body


def _text(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise PushRejected(400, "invalid_request",
                           "The body is not valid UTF-8. Send JSON encoded as UTF-8.",
                           dict(HEC_INVALID_DATA))


def parse_json_events(data: bytes, refused: Optional[List[Any]] = None
                      ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
    """Records of a JSON receiver body: `(records, errors, received)`.

    `received` counts what the sender sent; `errors` has one entry per rejected item
    (`{"item": position from 1, "error": why}`), at most `MAX_ERRORS_SHOWN` of them
    detailed. Raises `PushRejected` for an empty or oversized body.

    refused: a list that gets `(item number from 1, reason code, text)` for every
    rejected item, for the connection's list of rejected records. The text is the line
    as it was sent, or the item written as JSON again; None from item
    `MAX_REFUSED_TEXTS` on.
    """
    text = _text(data).strip()
    if not text:
        raise PushRejected(400, "invalid_request",
                           "The body is empty. Send one JSON object, a JSON array of "
                           "objects, or one JSON object per line.")
    limit = jsondepth.MAX_DEPTH
    whole: Any = None
    parsed_whole = False
    if text[0] in "[{":
        try:
            whole = jsonnumber.loads(text)
            parsed_whole = True
        except (ValueError, RecursionError):
            parsed_whole = False
    if parsed_whole and isinstance(whole, (list, dict)):
        items = whole if isinstance(whole, list) else [whole]
        # A body with an item nested deeper than every decoder reads is read line by
        # line: that is what a decoder that gives up on it has always made of it, and
        # one that does read it must not answer differently. So `_judge` says None
        # for such a body, and a body with too many items is refused for that only
        # when it is not one of those.
        if len(items) <= MAX_EVENTS:
            judged = _judge(items, {}, {}, refused is not None, limit)
        elif _beyond_reach(text, whole, 1 if isinstance(whole, list) else 0):
            judged = None
        else:
            raise too_large("The request holds %d events." % (len(items),))
        if judged is not None:
            records, errors, told = judged
            if refused is not None:
                refused.extend(told)
            return records, errors, len(items)
    items = []
    broken: Dict[int, str] = {}
    lines: Dict[int, str] = {}   # the text of each broken line, when `refused` wants it
    for line in text.split("\n"):
        line = line.strip()
        if not line:
            continue
        try:
            items.append(jsondepth.loads(line, limit, jsonnumber.loads))
        except (ValueError, RecursionError):
            # RecursionError: an item nested deeper than the limit, or than the
            # decoder goes.
            broken[len(items)] = "not valid JSON"
            if refused is not None and len(lines) < MAX_REFUSED_TEXTS:
                lines[len(items)] = line
            items.append(None)
    if len(items) > MAX_EVENTS:
        raise too_large("The request holds %d events." % (len(items),))
    judged = _judge(items, broken, lines, refused is not None, None)
    assert judged is not None   # what a line holds was measured when it was read
    records, errors, told = judged
    if refused is not None:
        refused.extend(told)
    return records, errors, len(items)


def _beyond_reach(text: str, value: Any, around: int = 0) -> bool:
    """Whether `value`, which `text` is the JSON of, nests deeper than every decoder
    reads, `around` levels of its own not counted."""
    reach = jsondepth.MOST_MAX_DEPTH + around
    return jsondepth.brackets(text) > reach and jsondepth.is_deep(text, value, 0, None, reach)


def _judge(items: List[Any], broken: Dict[int, str], lines: Dict[int, str], telling: bool,
           limit: Optional[int]
           ) -> Optional[Tuple[List[Dict[str, Any]], List[Dict[str, Any]],
                               List[Tuple[int, str, Optional[str]]]]]:
    """Sort the items of a JSON receiver body: `(records, errors, told)`, where `told`
    is what the caller's `refused` list gets.

    limit: how deep an item may nest, or None when the items were measured as they
        were read. An item deeper than that is refused like one that is not JSON, and
        the items beside it are taken. None is returned when an item is deeper than
        every decoder reads: the caller then reads the body line by line.
    """
    records: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    told: List[Tuple[int, str, Optional[str]]] = []
    for position, item in enumerate(items):
        why = broken.get(position)
        code = "invalid_json"
        if why is None and not isinstance(item, dict):
            why, code = "not a JSON object", "not_an_object"
            if limit is not None and isinstance(item, list):
                try:
                    written = json.dumps(item, separators=(",", ":"))
                except RecursionError:      # deeper than the encoder goes
                    return None
                if _beyond_reach(written, item):
                    return None
        if why is None and not item:
            why, code = "an empty object", "empty_object"
        if why is None:
            try:
                written = json.dumps(item, separators=(",", ":"))
            except RecursionError:
                return None
            # Never fewer brackets than levels, so few of them settle it.
            if limit is not None and jsondepth.brackets(written) > limit \
                    and jsondepth.is_deep(written, item, 0, None, limit):
                if _beyond_reach(written, item):
                    return None
                why = "not valid JSON"
            elif len(written) > MAX_EVENT_BYTES:
                why, code = "larger than %d KB" % (MAX_EVENT_BYTES // 1024,), \
                    "record_too_large"
        if why is None:
            records.append(item)
            continue
        if len(errors) < MAX_ERRORS_SHOWN:
            errors.append({"item": position + 1, "error": why})
        else:
            errors.append({"item": position + 1})
        if telling:
            text = lines.get(position)
            if text is None and position not in broken and len(told) < MAX_REFUSED_TEXTS:
                text = json.dumps(item, separators=(",", ":"), ensure_ascii=False,
                                  default=str)
            told.append((position + 1, code, text))
    return records, errors, told


def _hec_metadata(source: Mapping[str, Any]) -> Dict[str, Any]:
    kept = {}
    for name in ("time", "host", "source", "sourcetype", "index"):
        value = source.get(name)
        if value not in (None, ""):
            kept[name] = value
    return kept


def _hec_time(value: Any) -> Optional[str]:
    """HEC's `time` (epoch seconds, as a number or text) as RFC 3339, or None."""
    if isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    if not 0 < seconds < 4102444800:  # before 2100
        return None
    whole = datetime.fromtimestamp(seconds, timezone.utc)
    return whole.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (whole.microsecond // 1000,)


def hec_invalid(base: Dict[str, Any], number: int) -> PushRejected:
    body = dict(base)
    body["invalid-event-number"] = number
    return PushRejected(400, "invalid_request", base["text"], body)


ReadLine = Callable[[str], Optional[Dict[str, Any]]]
OwnTime = Callable[[Dict[str, Any]], Any]


def json_line(text: str) -> Optional[Dict[str, Any]]:
    """The object a line of text holds when the whole line is one JSON object, else
    None. The `read_line` of a source type that reads JSON."""
    line = text.strip()
    if line[:1] != "{" or line[-1:] != "}":
        return None
    try:
        found = jsondepth.loads(line, None, jsonnumber.loads)
    except (ValueError, RecursionError):
        return None
    return found if isinstance(found, dict) and found else None


def parse_hec_events(data: bytes, read_line: Optional[ReadLine] = None,
                     own_time: Optional[OwnTime] = None) -> List[Dict[str, Any]]:
    """Records of an HEC event body. Raises `PushRejected` with HEC's own reply for no
    data, bad JSON, a missing `event` or a blank one.

    read_line: asked for the record a text `event` stands for; None from it, or no
        function, keeps the text as `{"message": text}`.
    own_time: returns the time the source type finds in a record, or None. With it,
        HEC's `time` is copied to the record only when that finds nothing; without it,
        whenever the record has no field named `time`.
    """
    text = _text(data)
    position = 0
    length = len(text)
    records: List[Dict[str, Any]] = []
    number = 0
    while True:
        while position < length and text[position] in " \t\r\n":
            position += 1
        if position >= length:
            break
        try:
            # The envelope may be one level deeper than the event it carries.
            item, position = jsondepth.raw_decode(_DECODER, text, position,
                                                  jsondepth.MAX_DEPTH + 1)
        except (ValueError, RecursionError):
            raise hec_invalid(HEC_INVALID_DATA, number)
        if not isinstance(item, dict):
            raise hec_invalid(HEC_INVALID_DATA, number)
        if "event" not in item:
            raise hec_invalid(HEC_EVENT_REQUIRED, number)
        event = item["event"]
        if event is None or event == "" or event == {}:
            raise hec_invalid(HEC_EVENT_BLANK, number)
        if isinstance(event, dict):
            record = dict(event)
        elif isinstance(event, str):
            record = (read_line(event) if read_line is not None else None) \
                or {"message": event}
        else:
            record = {"event": event}
        fields = item.get("fields")
        if isinstance(fields, dict):
            for name, value in fields.items():
                record.setdefault(str(name), value)
        metadata = _hec_metadata(item)
        if metadata:
            record.setdefault("hec", metadata)
            when = _hec_time(metadata.get("time"))
            if when is not None and "time" not in record and not (
                    own_time is not None and _has_time(own_time, record)):
                # HEC carries the event time beside the event. Without a time of its
                # own the event gets it, so it is not stamped with the arrival time.
                record["time"] = when
        records.append(record)
        number += 1
        if number > MAX_EVENTS:
            raise too_large("The request holds more than %d events." % (MAX_EVENTS,))
    if not records:
        raise PushRejected(400, "invalid_request", HEC_NO_DATA["text"], dict(HEC_NO_DATA))
    return records


def _has_time(own_time: OwnTime, record: Dict[str, Any]) -> bool:
    try:
        return own_time(record) is not None
    except Exception:  # noqa: BLE001 - a record the reader cannot take has no time
        return False


def parse_hec_raw(data: bytes, params: Mapping[str, str],
                  read_line: Optional[ReadLine] = None) -> List[Dict[str, Any]]:
    """Records of an HEC raw body: one per non-empty line. `params` are the query
    parameters (`host`, `source`, `sourcetype`), kept under `hec`. `read_line` is asked
    for the record a line stands for, as in `parse_hec_events`."""
    metadata = _hec_metadata(params)
    records: List[Dict[str, Any]] = []
    for line in _text(data).split("\n"):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        if len(line.encode("utf-8")) > MAX_EVENT_BYTES:
            raise too_large("One line is larger than the per-event limit.")
        record: Dict[str, Any] = (read_line(line) if read_line is not None else None) \
            or {"message": line}
        if metadata:
            record.setdefault("hec", dict(metadata))
        records.append(record)
        if len(records) > MAX_EVENTS:
            raise too_large("The request holds more than %d lines." % (MAX_EVENTS,))
    if not records:
        raise PushRejected(400, "invalid_request", HEC_NO_DATA["text"], dict(HEC_NO_DATA))
    return records


__all__ = ["HEC_EVENT_BLANK", "HEC_EVENT_REQUIRED", "HEC_HEALTHY", "HEC_INVALID_AUTHORIZATION",
           "HEC_INVALID_DATA", "HEC_INVALID_TOKEN", "HEC_NO_DATA", "HEC_SERVER_BUSY",
           "HEC_SUCCESS", "HEC_TOKEN_DISABLED", "HEC_TOKEN_REQUIRED", "HEC_UNHEALTHY",
           "PushRejected", "decode_body", "json_line", "parse_hec_events", "parse_hec_raw",
           "parse_json_events", "too_large"]
