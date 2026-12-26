"""Example queries and stored-shape sample events for the generated source pages.

`docgen` shows three queries per source type. They are not written by hand: this module
builds them from the sample events of the source, with the field names and values those
events really have, and keeps a query only when it parses and returns at least one row
when it is run over the samples in memory. A page can therefore not show a field that
the source does not produce.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from trailgrep.sources import SourceType, source_records

Event = Dict[str, Any]
Example = Tuple[str, str]  # (what the query answers, the query)

RESERVED = ("ecs", "_type", "_all")
_SEGMENT = re.compile(r"^[A-Za-z_@%][A-Za-z0-9_\-]*$")
_BARE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:\-]*$")
_TIME_LIKE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:")
_WORD = re.compile(r"[A-Za-z]{5,}")
_OPAQUE = re.compile(r"^[0-9A-Fa-f\-]{16,}$|^\d{6,}$")
_ID_NAME = re.compile(r"(^|[._\-])(id|uuid|guid|serial|pid|ppid)$|Id$|ID$")
_MAX_VALUE = 60

# Normalized fields that say who or what an event is about, in the order they are
# preferred for grouping and for pivoting.
_WHO = ("source.ip", "user.name", "user.email", "resource.name")
_PIVOT = ("user.name", "user.email", "source.ip", "resource.name", "user.id")
_PIVOT_WORDS = {
    "user.name": ("See what one user did, counted by action.", "Find the events of one user."),
    "user.email": ("See what one user did, counted by action.", "Find the events of one user."),
    "user.id": ("See what one user did, counted by action.", "Find the events of one user."),
    "source.ip": ("See what one address did, counted by action.",
                  "Find the events from one address."),
    "resource.name": ("See what happened to one resource, counted by action.",
                      "Find the events about one resource."),
}


def stored_events(source: SourceType) -> List[Event]:
    """The samples of a source the way ingest stores them.

    The source hooks are applied (`unwrap`, the line parser), top-level keys that start
    with `_` are renamed, the normalizer fills `ecs` and `_type` is set. The fields that
    depend on the object or on the clock (`_time`, `_id`, `_file`) are left out.
    """
    from trailgrep.core import rename_reserved

    events = []  # type: List[Event]
    for record in source_records(source, copy.deepcopy(list(source.samples))):
        event = dict(rename_reserved(record))
        if source.normalize is not None:
            ecs = source.normalize(event)
            if ecs:
                event["ecs"] = ecs
        event["_type"] = source.id
        events.append(event)
    return events


def leaves(node: Any, prefix: Tuple[str, ...] = ()) -> Iterator[Tuple[Tuple[str, ...], Any]]:
    """Yield `(path segments, value)` for every value that is not an object.

    Arrays are not entered: an array is yielded whole, as the value of its path.
    """
    if isinstance(node, dict):
        for key in node:
            for item in leaves(node[key], prefix + (str(key),)):
                yield item
    elif prefix:
        yield prefix, node


def field_text(segments: Sequence[str]) -> Optional[str]:
    """Write a field path for a query, or None when the query language cannot name it."""
    if not segments:
        return None
    if all(_SEGMENT.match(segment) for segment in segments):
        return ".".join(segments)
    if any("`" in segment or "." in segment or not segment for segment in segments):
        return None
    return "`%s`" % ".".join(segments)


def value_text(value: Any) -> Optional[str]:
    """Write a value for a query, quoted when it needs to be; None when it is unusable."""
    if isinstance(value, bool) or value is None or isinstance(value, (dict, list)):
        return None
    if isinstance(value, float) and value != value:
        return None
    text = str(value)
    if not text or len(text) > _MAX_VALUE or "\n" in text or "\r" in text or "\t" in text:
        return None
    if isinstance(value, (int, float)) or _BARE.match(text):
        return text
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"')


def _ecs(event: Event, path: str) -> Any:
    node = event.get("ecs")  # type: Any
    for segment in path.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(segment)
    return node


def _raw_fields(event: Event) -> List[Tuple[str, Any]]:
    """Source fields of an event that a query can name, with scalar values."""
    found = []  # type: List[Tuple[str, Any]]
    for segments, value in leaves(event):
        if segments[0] in RESERVED or isinstance(value, (dict, list)):
            continue
        name = field_text(segments)
        if name is not None and value_text(value) is not None:
            found.append((name, value))
    return found


def _mirror(event: Event, wanted: Any, skip: Sequence[str] = ()) -> Optional[str]:
    """The source field that holds the same value as a normalized field, if any."""
    if wanted is None or len(str(wanted)) < 3:
        return None  # a short value such as `0` is found in unrelated fields too
    names = [name for name, value in _raw_fields(event)
             if name not in skip and not isinstance(value, bool) and str(value) == str(wanted)]
    if not names:
        return None
    return sorted(names, key=lambda name: (name.count("."), len(name), name))[0]


def _run(text: str, events: Sequence[Event]) -> bool:
    """True when the query parses and gives at least one complete row over `events`."""
    from trailgrep.query import compile_predicate, parse, run_stages

    try:
        query = parse(text)
        matches = compile_predicate(query.filter)
        matched = [event for event in events if matches(event)]
        if not matched:
            return False
        result = run_stages(copy.deepcopy(matched), query.stages)
    except Exception:
        return False
    rows = getattr(result, "rows", None)
    if rows is None:
        return bool(getattr(result, "events", None))
    return any(all(cell is not None for cell in row) for row in rows)


def _dull(source: SourceType, name: str, value: Any) -> bool:
    """True for a field that makes a poor example: a time, an identifier, free text."""
    plain = name.strip("`")
    if plain in source.timestamp_paths or plain == "message" or _ID_NAME.search(plain):
        return True
    if isinstance(value, str):
        return bool(_TIME_LIKE.match(value) or _OPAQUE.match(value) or len(value) > 40)
    return isinstance(value, (int, float)) and value > 10 ** 9


def _who(event: Event, order: Sequence[str] = _WHO) -> Optional[str]:
    for path in order:
        if value_text(_ecs(event, path)) is not None:
            return path
    return None


def _native(source: SourceType, events: Sequence[Event]) -> Iterator[Example]:
    """Filter on the source's own action field and count by its own actor field."""
    type_term = "_type=%s" % source.id
    partial = []  # type: List[Example]
    for event in events:
        action = _ecs(event, "event.action")
        action_field = _mirror(event, action)
        if action_field is None:
            continue
        who = _who(event)
        group = _mirror(event, _ecs(event, who), skip=(action_field,)) if who else None
        shown = value_text(action)
        if shown is None:
            continue
        if group is not None:
            yield ("Count `%s` events by `%s`." % (action, group.strip("`")),
                   "%s %s=%s | stats count() by %s" % (type_term, action_field, shown, group))
        elif who is not None:
            partial.append(("Count `%s` events by `ecs.%s`." % (action, who),
                            "%s %s=%s | stats count() by ecs.%s"
                            % (type_term, action_field, shown, who)))
    for example in partial:
        yield example


def _failures(source: SourceType, events: Sequence[Event]) -> Iterator[Example]:
    for event in events:
        if _ecs(event, "event.outcome") != "failure":
            continue
        for path in ("user.name", "user.email", "source.ip", "resource.name", "event.action"):
            if value_text(_ecs(event, path)) is not None:
                yield ("Count failed events by `ecs.%s`, most frequent first." % path,
                       "_type=%s ecs.event.outcome=failure | stats count() by ecs.%s"
                       " | sort -count" % (source.id, path))


def _protocol(source: SourceType, events: Sequence[Event]) -> Iterator[Example]:
    type_term = "_type=%s" % source.id
    if any(_ecs(event, "dns.question.name") is not None for event in events):
        yield ("List the names that are looked up most.",
               "%s | stats count() by ecs.dns.question.name | sort -count | limit 20" % type_term)
    if any(_ecs(event, "http.response.status_code") is not None for event in events):
        yield ("Count client and server errors by path.",
               "%s ecs.http.response.status_code>=400 | stats count() by ecs.url.path"
               " | sort -count" % type_term)
        yield ("Count requests by status code.",
               "%s | stats count() by ecs.http.response.status_code" % type_term)
    if any(_ecs(event, "destination.port") is not None for event in events):
        yield ("List the destinations and ports with the most events.",
               "%s | stats count() by ecs.destination.ip, ecs.destination.port"
               " | sort -count | limit 20" % type_term)


def _pivot(source: SourceType, events: Sequence[Event]) -> Iterator[Example]:
    """Everything one user, address or resource did, counted by action."""
    for path in _PIVOT:
        for event in reversed(list(events)):
            shown = value_text(_ecs(event, path))
            if shown is None:
                continue
            words = _PIVOT_WORDS[path]
            if path == "source.ip" and _ecs(event, "destination.ip") is not None:
                group = "ecs.destination.ip"
                if _ecs(event, "destination.port") is not None:
                    group += ", ecs.destination.port"
                yield ("See what one address connected to.",
                       "_type=%s ecs.source.ip=%s | stats count() by %s"
                       % (source.id, shown, group))
            elif _ecs(event, "event.action") is not None:
                yield (words[0], "_type=%s ecs.%s=%s | stats count() by ecs.event.action"
                       % (source.id, path, shown))
            else:
                yield (words[1], "_type=%s ecs.%s=%s" % (source.id, path, shown))
            break


def _general(source: SourceType, events: Sequence[Event]) -> Iterator[Example]:
    type_term = "_type=%s" % source.id
    if any(_ecs(event, "event.action") is not None for event in events):
        yield ("Count events by action.",
               "%s | stats count() by ecs.event.action | sort -count | limit 20" % type_term)
    seen = []  # type: List[str]
    for event in events:
        for name, value in _raw_fields(event):
            if name in seen or _dull(source, name, value):
                continue
            seen.append(name)
            yield ("Count events by `%s`." % name.strip("`"),
                   "%s | stats count() by %s | sort -count" % (type_term, name))
            yield ("Find the events where `%s` is `%s`." % (name.strip("`"), value),
                   "%s %s=%s" % (type_term, name, value_text(value)))
    for event in events:
        message = event.get("message")
        if isinstance(message, str):
            for word in _WORD.findall(message)[:2]:
                yield ("Find the events that contain the word `%s`." % word,
                       "%s %s" % (type_term, word))
    yield ("Look at ten events of this source type.", "%s | limit 10" % type_term)


def example_queries(source: SourceType, events: Optional[Sequence[Event]] = None,
                    count: int = 3) -> List[Example]:
    """Up to `count` example queries for a source, each one checked against its samples.

    events: the result of `stored_events(source)`, when the caller has it already.
    Returns `(description, query)` pairs. Every query parsed and returned at least one
    row with no empty cell when it was run over the sample events in memory.
    """
    from trailgrep.core import all_values

    if events is None:
        events = stored_events(source)
    searchable = []  # type: List[Event]
    for event in events:
        event = dict(event)
        event["_all"] = all_values(event)
        searchable.append(event)
    if source.category == "network":
        makers = (_native, _protocol, _failures, _pivot, _general)
    else:
        makers = (_native, _failures, _pivot, _protocol, _general)
    chosen = []  # type: List[Example]
    for make in makers:
        for description, text in make(source, events):
            if len(chosen) >= count:
                return chosen
            if any(text == other for _, other in chosen):
                continue
            # A value with a backtick or a line break cannot be shown as inline code.
            if "\n" in description or description.count("`") % 2:
                continue
            if not _run(text, searchable):
                continue
            chosen.append((description, text))
            # One query of each kind is enough while other kinds are still to come.
            if make is not _general:
                break
    return chosen
