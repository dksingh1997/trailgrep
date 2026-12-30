"""The shape of the events in the built-in indexes.

Every event has `_time` (RFC 3339 UTC, milliseconds), `_type` and `_id`. The `_id` is
worked out once, when the event is accepted, from something that does not change when a
write is retried: the audit event id, the detection id, or a number given to the event
when it was accepted. A retry therefore writes the same `_id`, and the writer skips an
`_id` it has already written.

Audit (`_type` = `trailgrep:audit`):

    {"_time": "...", "_type": "trailgrep:audit", "_id": "9f0c...", "event_id": "aud_...",
     "actor": {"id": "usr_...", "type": "user", "name": "ana", "ip": "198.51.100.7",
               "session": "ses_...", "user_id": "usr_..."},
     "action": "rule.update",                       # <noun>.<verb>
     "target": {"kind": "rule", "id": "aws.iam.new-key", "name": "New access key"},
     "outcome": "success",                          # success | failure | denied
     "request_id": "req_...", "source": "api",      # api | app | mcp | system
     "query": {"text": "...", "start": "...", "end": "...", "indexes": ["main"],
               "rows": 20, "bytes_scanned": 52000, "duration_ms": 14},
     "changed": ["severity"], "before": {...}, "after": {...}, "detail": {...}}

`query` is present for actions that ran a query. `changed`, `before` and `after` are
present for changes to stored resources. Everything else the caller sent is in `detail`.

Usage (`_type` = `trailgrep:usage`):

    {"_time": "...", "_type": "trailgrep:usage", "_id": "...", "metric": "bytes_ingested",
     "amount": 52000, "index": "main", "source_type": "aws:cloudtrail",
     "connection_id": "con_...", "actor": {"id": "usr_...", "type": "user"},
     "source": "api"}

Detection (`_type` = `trailgrep:detection`): the record of docs/spec/detections.md section 3,
unchanged, with `_id` taken from `detection_id`.
"""

import hashlib
import json
import re
from datetime import datetime
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from trailgrep.core import UTC, TimeError, all_values, parse_time, to_rfc3339
from trailgrep.store.audit import scrub
from trailgrep.store.errors import ValidationError
from trailgrep.store.records import actor_dict, new_id

from .names import AUDIT_TYPE, DETECTION_TYPE, USAGE_TYPE

OUTCOMES = ("success", "failure", "denied")
SOURCES = ("api", "app", "mcp", "system")
MAX_EVENT_BYTES = 256 * 1024
MAX_SAMPLES = 5

#: Usage metric names, and the other spellings callers use for them.
METRIC_ALIASES = {"queries": "queries_run", "query": "queries_run",
                  "events": "events_ingested", "bytes": "bytes_ingested"}
_METRIC = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SOURCE = re.compile(r"^[A-Za-z0-9_:.\-]{1,64}$")
_QUERY_FACTS = (
    ("text", ("text", "query")), ("start", ("start",)), ("end", ("end",)),
    ("indexes", ("indexes",)), ("rows", ("rows", "rows_returned", "row_count")),
    ("bytes_scanned", ("bytes_scanned",)), ("duration_ms", ("duration_ms", "total_ms")),
)
_EPOCH = datetime.fromtimestamp(0, UTC)
_USAGE_KEYS = ("metric", "amount", "index", "source_type", "connection_id", "connection",
               "actor", "source", "_time", "time", "when", "event_id", "_type", "_id",
               "_all", "_ingest_time", "detail")


def stable_id(kind: str, key: str) -> str:
    """16 hex characters that are the same every time for the same kind and key."""
    # surrogatepass: a key that holds half of a surrogate pair still gets its id.
    return hashlib.sha1(("%s#%s" % (kind, key)).encode("utf-8", "surrogatepass")
                        ).hexdigest()[:16]


def event_time(value: Any, now: float) -> str:
    """`_time` for an event: the given time, or `now` when it is missing or unreadable."""
    moment = None
    if value is not None and not isinstance(value, bool):
        try:
            moment = parse_time(value, datetime.fromtimestamp(now, UTC))
        except (TimeError, ValueError, TypeError, OverflowError):
            moment = None
    if moment is None:
        moment = datetime.fromtimestamp(now, UTC)
    return to_rfc3339(moment)


def own_time(raw: Mapping, now: float) -> bool:
    """Whether an event carries a time of its own, so that its `_time` is the same
    whenever it is put into shape and by whichever server. An event without one (no
    time, a time that cannot be read, or one that is told from now, such as `-5m`)
    gets the moment at which it is shaped."""
    value = raw.get("_time") or raw.get("time")
    return value is not None and event_time(value, now) == event_time(value, now - 86400.0)


def time_span(times: Iterable[Any]) -> Optional[Tuple[int, int]]:
    """Whole seconds `(start, end)` since 1970 such that every one of these `_time`
    texts is in `[start, end)`, with a second to spare before and after: the time
    range of a search that looks for the events again. None when there is no time,
    or one that cannot be read or is before 1970: such a search takes no range."""
    low = high = None   # type: Optional[float]
    for value in times:
        try:
            moment = parse_time(value, _EPOCH).timestamp()
        except (TimeError, ValueError, TypeError, OverflowError):
            return None
        low = moment if low is None else min(low, moment)
        high = moment if high is None else max(high, moment)
    if low is None or high is None or low < 1:
        return None
    return int(low) - 1, int(high) + 2


def _text(value: Any, limit: int = 2000) -> Optional[str]:
    if value is None or isinstance(value, (dict, list, tuple)):
        return None
    text = value if isinstance(value, str) else str(value)
    return text[:limit] if text else None


def _whole(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value)


def actor_part(value: Any, full: bool = True) -> Dict[str, Any]:
    """The `actor` object: id, type and name, plus ip, session and user_id when `full`."""
    session = None
    if isinstance(value, Mapping):
        session = value.get("session") or value.get("session_id")
    try:
        who = actor_dict(value)
    except ValidationError:
        who = {"id": "unknown", "type": "actor"}
    out = {"id": str(who["id"]), "type": str(who.get("type") or "actor")}  # type: Dict[str, Any]
    name = _text(who.get("name"), 255)
    if name:
        out["name"] = name
    if not full:
        return out
    ip = _text(who.get("ip"), 64)
    if ip:
        out["ip"] = ip
    session = _text(session or who.get("session_id"), 255)
    if session:
        out["session"] = session
    user_id = _text(who.get("user_id"), 255)
    if user_id:
        out["user_id"] = user_id
    return out


def target_part(value: Any) -> Optional[Dict[str, Any]]:
    """The `target` object (kind, id, name) from a mapping, a store record or an id."""
    if value is None:
        return None
    if isinstance(value, Mapping):
        found = {key: _text(value.get(key), 255) for key in ("kind", "id", "name")}
    elif hasattr(value, "kind") and hasattr(value, "id"):
        body = getattr(value, "body", None)
        name = body.get("name") if isinstance(body, Mapping) else None
        found = {"kind": _text(value.kind, 255), "id": _text(value.id, 255),
                 "name": _text(name, 255)}
    else:
        found = {"id": _text(value, 255)}
    found = {key: text for key, text in found.items() if text}
    return found or None


def _query_part(raw: Mapping, detail: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    given = raw.get("query")
    if given is None:
        given = detail.pop("query", None)
    if given is None:
        return None
    facts = dict(given) if isinstance(given, Mapping) else {"text": given}
    out = {}  # type: Dict[str, Any]
    for name, spellings in _QUERY_FACTS:
        value = None
        for spelling in spellings:
            if facts.get(spelling) is not None:
                value = facts[spelling]
                break
        if value is None and not isinstance(given, Mapping):
            # The query was sent as text, with its facts beside it in `detail`.
            for spelling in spellings:
                if spelling == "query" or spelling not in detail:
                    continue
                found = detail.pop(spelling)
                if found is not None:
                    value = found
                    break
        if value is None:
            continue
        if name == "text":
            value = _text(value, 20000)
        elif name in ("start", "end"):
            if isinstance(value, (int, float, datetime)) and not isinstance(value, bool):
                value = to_rfc3339(parse_time(value))
            else:
                value = _text(value, 64)
        elif name == "indexes":
            names = value if isinstance(value, (list, tuple)) else [value]
            value = [text for text in (_text(item, 255) for item in names) if text]
        elif name == "duration_ms":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                value = None
            elif float(value) == int(value):
                value = int(value)
        else:
            value = _whole(value)
        if value is not None and value != []:
            out[name] = value
    return out or None


def audit_event(raw: Mapping, now: float) -> Dict[str, Any]:
    """Put an audit event into the shape of the `_audit` index.

    `raw` is an event from the store's audit outbox, or what a caller passed to
    `write_audit`: `action` is required; `actor`, `target` (or `resource`), `outcome`,
    `request_id`, `source`, `query`, `detail`, `changed`, `before`, `after`, `_time` and
    `event_id` are optional. Raises ValueError when `action` is missing.
    """
    if not isinstance(raw, Mapping):
        raise ValueError("an audit event must be an object, not %s" % type(raw).__name__)
    action = raw.get("action")
    if not isinstance(action, str) or not action.strip():
        raise ValueError("an audit event needs an action such as rule.update")
    detail = dict(raw["detail"]) if isinstance(raw.get("detail"), Mapping) else {}
    event_id = _text(raw.get("event_id"), 255) or new_id("aud", now)
    actor = actor_part(raw.get("actor"))
    outcome = _text(raw.get("outcome"), 32) or "success"
    event = {"_time": event_time(raw.get("_time") or raw.get("time"), now),
             "_type": AUDIT_TYPE, "_id": stable_id("audit", event_id), "event_id": event_id,
             "actor": actor, "action": action.strip()[:255],
             "outcome": outcome.lower()}  # type: Dict[str, Any]
    target = target_part(raw["target"] if raw.get("target") is not None
                         else raw.get("resource"))
    if target:
        event["target"] = target
    request_id = _text(raw.get("request_id") or detail.pop("request_id", None), 255)
    if request_id:
        event["request_id"] = request_id
    via = raw["actor"].get("via") if isinstance(raw.get("actor"), Mapping) else None
    source = raw.get("source") or detail.pop("source", None)
    if not source and via in SOURCES:
        source = via
    source = _text(source, 64)
    if source and _SOURCE.match(source):
        event["source"] = source
    query = _query_part(raw, detail)
    if query:
        event["query"] = query
    if isinstance(raw.get("changed"), (list, tuple)):
        event["changed"] = [str(item) for item in raw["changed"]][:200]
    for name in ("before", "after"):
        if raw.get(name) is not None:
            event[name] = scrub(raw[name])
    if detail:
        event["detail"] = scrub(detail)
    return event


def canonical_metric(name: Any) -> str:
    """The metric name as stored: lower case, with the short spellings expanded."""
    if not isinstance(name, str) or not _METRIC.match(name.strip().lower()):
        raise ValueError("a usage metric is a name such as bytes_ingested, not %r" % (name,))
    lowered = name.strip().lower()
    return METRIC_ALIASES.get(lowered, lowered)


def usage_event(raw: Mapping, now: float, key: str) -> Dict[str, Any]:
    """Put a usage event into the shape of the `_usage` index.

    `raw` needs `metric` and `amount` (a number that is not negative). Optional:
    `index`, `source_type`, `connection_id`, `actor`, `source`, `_time`, `event_id`.
    Any other key is kept under `detail`. `key` names this event when the caller gave no
    `event_id`; it must be the same on every retry of the same event.
    """
    if not isinstance(raw, Mapping):
        raise ValueError("a usage event must be an object, not %s" % type(raw).__name__)
    metric = canonical_metric(raw.get("metric"))
    amount = raw.get("amount")
    if isinstance(amount, bool) or not isinstance(amount, (int, float)) or amount < 0 \
            or amount != amount or amount == float("inf"):
        raise ValueError("the amount of %s must be a number that is not negative, not %r"
                         % (metric, amount))
    if isinstance(amount, float) and amount == int(amount):
        amount = int(amount)
    event_id = _text(raw.get("event_id"), 255)
    event = {"_time": event_time(raw.get("_time") or raw.get("time") or raw.get("when"), now),
             "_type": USAGE_TYPE, "_id": stable_id("usage", event_id or key),
             "metric": metric, "amount": amount}  # type: Dict[str, Any]
    if event_id:
        event["event_id"] = event_id
    for name, value in (("index", raw.get("index")), ("source_type", raw.get("source_type")),
                        ("connection_id", raw.get("connection_id") or raw.get("connection"))):
        text = _text(value, 255)
        if text:
            event[name] = text
    if raw.get("actor") is not None:
        event["actor"] = actor_part(raw["actor"], full=False)
    source = _text(raw.get("source"), 64)
    if source and _SOURCE.match(source):
        event["source"] = source
    detail = dict(raw["detail"]) if isinstance(raw.get("detail"), Mapping) else {}
    for name, value in raw.items():
        if name not in _USAGE_KEYS and value is not None:
            detail[str(name)] = value
    if detail:
        event["detail"] = scrub(detail)
    return event


def detection_event(raw: Any, now: float) -> Dict[str, Any]:
    """Put a detection into the shape of the `_detections` index.

    `raw` is the detection record of docs/spec/detections.md section 3, as a mapping or
    an object with `to_dict()`. It needs `detection_id` (or `id`). Raises ValueError
    otherwise.
    """
    if not isinstance(raw, Mapping) and callable(getattr(raw, "to_dict", None)):
        raw = raw.to_dict()
    if not isinstance(raw, Mapping):
        raise ValueError("a detection must be an object, not %s" % type(raw).__name__)
    detection_id = _text(raw.get("detection_id") or raw.get("id"), 255)
    if not detection_id:
        raise ValueError("a detection needs a detection_id")
    when = raw.get("_time") or raw.get("time") or raw.get("created_at") or raw.get("window_end")
    event = {"_time": event_time(when, now), "_type": DETECTION_TYPE,
             "_id": stable_id("detection", detection_id),
             "detection_id": detection_id}  # type: Dict[str, Any]
    for name, value in raw.items():
        if name in ("_time", "_type", "_id", "_all", "_ingest_time", "id", "detection_id",
                    "time") or value is None:
            continue
        if name == "samples" and isinstance(value, (list, tuple)):
            value = [_sample(item) for item in list(value)[:MAX_SAMPLES]]
        event[str(name)] = value
    return event


def _sample(sample: Any) -> Any:
    if isinstance(sample, Mapping):
        return {key: value for key, value in sample.items() if key != "_all"}
    return sample


# -- finishing an event before it is buffered ------------------------------------------


def encoded_size(event: Mapping) -> int:
    """Bytes of the event as the engine receives it."""
    return len(json.dumps(event, separators=(",", ":"), ensure_ascii=False,
                          default=str).encode("utf-8"))


def _shorten(value: Any, limit: int) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + "... (%d characters)" % len(value)
    if isinstance(value, Mapping):
        return {key: _shorten(item, limit) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_shorten(item, limit) for item in value]
    return value


def fit(event: Dict[str, Any], max_bytes: int = MAX_EVENT_BYTES) -> Dict[str, Any]:
    """Make an oversized event small enough to index, marking it `truncated`.

    The parts that grow without limit go first: all but one sample of a detection, then
    the `before` and `after` bodies of an audit event, then every long string.
    """
    if encoded_size(event) <= max_bytes:
        return event
    event = dict(event)
    event["truncated"] = True
    if isinstance(event.get("samples"), list) and len(event["samples"]) > 1:
        event["samples"] = event["samples"][:1]
    for name in ("before", "after"):
        if name in event:
            event[name] = "{...}"
    for limit in (2000, 200, 40):
        if encoded_size(event) <= max_bytes:
            break
        kept = {name: event[name] for name in ("_time", "_type", "_id")}
        event = _shorten(event, limit)
        event.update(kept)
    return event


def encodable(value: Any) -> Any:
    """`value` with every text of it in a form that can be encoded as UTF-8. A JSON
    string may carry half of a surrogate pair (`"\\ud83d"`: a text cut in the middle
    of an emoji); no index can take it. Such a half becomes U+FFFD, and two halves
    that belong together become their character. Names of fields are treated alike."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
            return value
        except UnicodeEncodeError:
            return value.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    if isinstance(value, Mapping):
        return {encodable(key): encodable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [encodable(item) for item in value]
    return value


def finish(event: Dict[str, Any], now: float) -> Dict[str, Any]:
    """Add `_ingest_time` and the `_all` search field. Call once, when the event is
    accepted; the result is what every retry sends. A text that cannot be encoded is
    made encodable (`encodable`), so that the event is written and not refused."""
    try:
        event = fit(event)
    except UnicodeEncodeError:
        event = fit(encodable(event))
    event["_ingest_time"] = to_rfc3339(datetime.fromtimestamp(now, UTC))
    event.pop("_all", None)
    event["_all"] = all_values(event)
    return event


def drop_report(index_query_name: str, counts: Mapping, now: float, key: str) -> Dict[str, Any]:
    """The audit event that says events for a built-in index were lost.

    counts: `dropped` (the buffer was full), `rejected` (the engine refused them),
    `oldest` and `newest` (the `_time` span of the dropped events).
    """
    detail = {name: counts[name] for name in ("dropped", "rejected", "oldest", "newest")
              if counts.get(name)}
    detail["reason"] = ("The engine did not accept writes and the buffer for %s reached its "
                        "size limit, or the engine refused the events." % index_query_name)
    return audit_event({
        "event_id": "drop:" + key, "actor": None, "action": "sysindex.drop",
        "target": {"kind": "index", "id": index_query_name, "name": index_query_name},
        "outcome": "failure", "source": "system", "detail": detail}, now)


def sample_events() -> List[Dict[str, Any]]:
    """One example of each shape, for documentation and tests."""
    now = 1798106700.0  # 2026-12-24T10:05:00Z
    return [
        audit_event({
            "event_id": "aud_example", "action": "query.run", "outcome": "success",
            "actor": {"id": "usr_example", "type": "user", "name": "ana",
                      "ip": "198.51.100.7", "session_id": "ses_example"},
            "request_id": "req_example", "source": "app",
            "query": {"text": "_type=aws:cloudtrail | count", "start": "2026-12-24T09:05:00Z",
                      "end": "2026-12-24T10:05:00Z", "indexes": ["main"], "rows": 1,
                      "bytes_scanned": 52000, "duration_ms": 14}}, now),
        usage_event({"metric": "bytes_ingested", "amount": 52000, "index": "main",
                     "source_type": "aws:cloudtrail", "connection_id": "con_example",
                     "event_id": "example"}, now, "example"),
        detection_event({
            "detection_id": "d_example", "rule_id": "aws.iam.access-key-created-for-another-user",
            "rule_name": "IAM access key created for another user", "severity": "high",
            "status": "active", "tags": ["attack.t1098.001"],
            "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
            "window_start": "2026-12-24T10:00:00.000Z", "window_end": "2026-12-24T10:05:00.000Z",
            "count": 1, "title": "Access key created for deploy-bot", "mode": "stream",
            "latency_ms": 840}, now),
    ]
