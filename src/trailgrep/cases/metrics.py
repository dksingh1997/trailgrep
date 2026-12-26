"""Figures about cases over a period: how many were opened and resolved, what is open
now, and how long resolving takes.

    case_metrics(records, start, end)     # records: the cases the caller may see

`start` and `end` are epoch seconds, start inclusive and end exclusive. The figures:

    opened            cases opened in the period
    resolved          cases resolved in the period
    open_now          cases not resolved at this moment, whenever they were opened:
                      their number, per status and per severity
    time_to_resolve   over the cases resolved in the period: how many, and the median
                      and the 90th percentile of the seconds from opened to resolved
    by_owner          the same counts per owner (None is "unassigned"), most open first
    by_resolution     the cases resolved in the period per resolution text

A case that was merged into another one is a pointer to it. It is left out of every
figure and counted under `merged`, so one investigation is not counted twice.

A resolution is a sentence a person wrote. `by_resolution` groups the cases whose
sentence is the same (ignoring case and spacing) and shows it as the newest of them wrote
it, most common first. It keeps the `RESOLUTIONS_SHOWN` most common; the rest are
counted in `other_resolutions`. `records` are expected newest first.

The median of an even number of cases is the mean of the middle two. The 90th
percentile is the nearest rank: the smallest duration that at least 90% of the cases
are at or below.
"""

import math
from typing import Any, Dict, Iterable, List, Optional

from trailgrep.core.timeutil import TimeError, parse_rfc3339
from trailgrep.store.records import timestamp
from trailgrep.store.validators import CASE_STATUSES, SEVERITIES

__all__ = ["case_metrics", "RESOLUTIONS_SHOWN"]

RESOLUTIONS_SHOWN = 20
#: Most severe first, the order a reader looks for.
_BY_SEVERITY = tuple(reversed(SEVERITIES))
_OPEN_STATUSES = tuple(status for status in CASE_STATUSES if status != "resolved")


def _epoch(text: Any) -> Optional[float]:
    if not isinstance(text, str) or not text:
        return None
    try:
        return parse_rfc3339(text).timestamp()
    except (TimeError, ValueError):
        return None


def _median(values: List[float]) -> Optional[int]:
    if not values:
        return None
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return int(round(ordered[middle]))
    return int(round((ordered[middle - 1] + ordered[middle]) / 2.0))


def _percentile(values: List[float], fraction: float) -> Optional[int]:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, int(math.ceil(fraction * len(ordered))))
    return int(round(ordered[rank - 1]))


def _iso(epoch: float) -> str:
    return timestamp(epoch)[:19] + "Z"


def case_metrics(records: Iterable[Any], start: int, end: int) -> Dict[str, Any]:
    """The figures of the module text for these case records and this period."""
    opened = resolved = merged = counted = 0
    open_status = dict((name, 0) for name in _OPEN_STATUSES)
    open_severity = dict((name, 0) for name in _BY_SEVERITY)
    durations = []  # type: List[float]
    owners = {}  # type: Dict[Optional[str], Dict[str, Any]]
    resolutions = {}  # type: Dict[str, Dict[str, Any]]

    def owner_row(name: Optional[str]) -> Dict[str, Any]:
        return owners.setdefault(name, {"owner": name, "opened": 0, "resolved": 0,
                                        "open_now": 0, "durations": []})

    for record in records:
        body = record.body if isinstance(getattr(record, "body", None), dict) else {}
        if body.get("merged_into"):
            merged += 1
            continue
        counted += 1
        owner = body.get("owner") if isinstance(body.get("owner"), str) and body.get("owner") \
            else None
        status = body.get("status") or "open"
        began = _epoch(body.get("opened_at")) or _epoch(getattr(record, "created_at", None))
        if began is not None and start <= began < end:
            opened += 1
            owner_row(owner)["opened"] += 1
        if status != "resolved":
            open_status[status] = open_status.get(status, 0) + 1
            severity = body.get("severity")
            name = severity if isinstance(severity, str) and severity in open_severity \
                else "unknown"
            open_severity[name] = open_severity.get(name, 0) + 1
            owner_row(owner)["open_now"] += 1
            continue
        done = _epoch(body.get("resolved_at"))
        if done is None or not start <= done < end:
            continue
        resolved += 1
        row = owner_row(owner)
        row["resolved"] += 1
        if began is not None and done >= began:
            durations.append(done - began)
            row["durations"].append(done - began)
        text = " ".join(str(body.get("resolution") or "").split())
        group = resolutions.setdefault(text.lower(), {"resolution": text or None, "cases": 0})
        group["cases"] += 1

    by_owner = []
    for row in owners.values():
        by_owner.append({"owner": row["owner"], "opened": row["opened"],
                         "resolved": row["resolved"], "open_now": row["open_now"],
                         "median_seconds_to_resolve": _median(row["durations"])})
    by_owner.sort(key=lambda row: (-row["open_now"], -row["resolved"], -row["opened"],
                                   row["owner"] is None, row["owner"] or ""))
    by_resolution = sorted(resolutions.values(),
                           key=lambda row: (-row["cases"], (row["resolution"] or "").lower()))
    return {
        "window": {"start": _iso(start), "end": _iso(end)},
        "cases": counted,
        "merged": merged,
        "opened": opened,
        "resolved": resolved,
        "open_now": {"total": sum(open_status.values()), "by_status": open_status,
                     "by_severity": open_severity},
        "time_to_resolve": {"cases": len(durations), "median_seconds": _median(durations),
                            "p90_seconds": _percentile(durations, 0.9)},
        "by_owner": by_owner,
        "by_resolution": by_resolution[:RESOLUTIONS_SHOWN],
        "other_resolutions": sum(row["cases"] for row in by_resolution[RESOLUTIONS_SHOWN:]),
    }
