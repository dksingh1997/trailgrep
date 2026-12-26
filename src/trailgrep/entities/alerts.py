"""Reading alert records: which entities an alert is about, when it fired, a short form.

Alerts belong to the detect service. Its records are read here without assuming more
than docs/spec/detections.md, section 3, promises (`rule_id`, `title`, `severity`,
`group`, `samples`, `window_end`), and every field is optional.
"""

from typing import Any, Dict, List, Optional, Set, Tuple

from .fields import KINDS, entities_of_events, kind_of_field
from .resolve import resolve

__all__ = ["alert_entities", "alert_time", "alert_summary", "sorted_entities"]

_SAMPLE_KEYS = ("samples", "sample_events", "events")
_TIME_KEYS = ("time", "_time", "fired_at", "window_end", "last_seen", "first_seen")
#: Shapes that say what a bare group value is. A plain word could be anything, so it is
#: not taken as an entity.
_SURE = ("an IPv", "an AWS access key", "a GitHub token", "an MD5", "a SHA-",
         "an AWS identity ARN", "an email address")


def alert_entities(body: Any) -> Set[Tuple[str, str]]:
    """`(kind, value)` for every entity an alert names: its own `entities` list, the
    entities of its sample events, and its group values."""
    found = set()  # type: Set[Tuple[str, str]]
    if not isinstance(body, dict):
        return found
    listed = body.get("entities")
    if isinstance(listed, list):
        for item in listed:
            if isinstance(item, dict) and item.get("kind") in KINDS \
                    and isinstance(item.get("value"), str) and item["value"]:
                found.add((item["kind"], item["value"]))
    for key in _SAMPLE_KEYS:
        samples = body.get(key)
        if isinstance(samples, list):
            for entity in entities_of_events(samples):
                found.add((entity.kind, entity.value))
    group = body.get("group")
    if isinstance(group, dict):
        for field, value in group.items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                value = str(value)
            if not isinstance(value, str) or not value:
                continue
            kind = kind_of_field(field)
            if kind is None and isinstance(field, str) and not field.startswith("ecs."):
                kind = kind_of_field("ecs." + field)
            if kind is not None:
                found.add((kind, value))
                continue
            candidates = resolve(value)
            if candidates and candidates[0].reason.startswith(_SURE):
                found.add((candidates[0].kind, candidates[0].value))
    return found


def alert_time(record: Any) -> Optional[str]:
    """When the alert fired, as the text the record holds; its creation time otherwise."""
    body = getattr(record, "body", None)
    if isinstance(body, dict):
        for key in _TIME_KEYS:
            value = body.get(key)
            if isinstance(value, str) and value:
                return value
    return getattr(record, "created_at", None)


def alert_summary(record: Any) -> Dict[str, Any]:
    """The few facts of an alert that a case or an entity page lists."""
    body = record.body if isinstance(getattr(record, "body", None), dict) else {}
    return {
        "id": record.id,
        "title": body.get("title") or body.get("rule_name") or body.get("rule_id") or record.id,
        "severity": body.get("severity"),
        "status": body.get("status") or "open",
        "rule_id": body.get("rule_id"),
        "time": alert_time(record),
        "created_at": getattr(record, "created_at", None),
        "case_id": body.get("case_id"),
    }


def sorted_entities(found: Set[Tuple[str, str]]) -> List[Dict[str, str]]:
    """Entities as a list in a fixed order: by kind as in `KINDS`, then by value."""
    order = {kind: number for number, kind in enumerate(KINDS)}
    return [{"kind": kind, "value": value}
            for kind, value in sorted(found, key=lambda item: (order.get(item[0], 99), item[1]))]
