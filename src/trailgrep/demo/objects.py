"""Time, rhythm and files for the demo generator.

`Period` is the span the demo covers. `spread` places a number of events over it with a
working-day rhythm, `Output` writes objects below a folder and remembers what it wrote.
Nothing here reads the clock or an unseeded random source: the same inputs give the same
bytes.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import time
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

HOUR = 3600
DAY = 86400

# Share of a working day's activity in each local hour, for people.
_HOURLY = (0.03, 0.02, 0.02, 0.02, 0.03, 0.05, 0.12, 0.35, 0.75, 1.0, 1.0, 0.95,
           0.7, 0.9, 1.0, 1.0, 0.9, 0.65, 0.4, 0.25, 0.2, 0.15, 0.08, 0.05)
_WEEKEND = 0.12


class Period(object):
    """`days` whole days that end at `now`, cut down to the minute."""

    def __init__(self, now: float, days: float) -> None:
        if days < 1:
            raise ValueError("the demo covers at least one day")
        self.end = int(now) // 60 * 60
        self.start = self.end - int(round(days * DAY))
        self.days = days

    def hours(self) -> List[Tuple[int, int]]:
        """`(start, end)` of each UTC hour that overlaps the period, clipped to it."""
        out = []
        hour = self.start // HOUR * HOUR
        while hour < self.end:
            out.append((max(hour, self.start), min(hour + HOUR, self.end)))
            hour += HOUR
        return out

    def story_time(self, hours_before_end: float) -> int:
        """The start of a story. `hours_before_end` is its place in a period of two weeks
        or more; a shorter period keeps the order and brings the stories closer."""
        span = (self.end - self.start) / float(HOUR)
        scale = min(1.0, (span - 2.0) / (14 * 24 - 2.0))
        return int(self.end - max(2.75, hours_before_end * scale) * HOUR) // 60 * 60

    def days_list(self) -> List[int]:
        """The start (UTC midnight) of each day that overlaps the period."""
        day = self.start // DAY * DAY
        out = []
        while day < self.end:
            out.append(day)
            day += DAY
        return out


def people_weight(moment: float, offset_hours: int = -5) -> float:
    """How busy people are at `moment`, 0 to 1, for a place `offset_hours` from UTC."""
    local = time.gmtime(moment + offset_hours * HOUR)
    weight = _HOURLY[local.tm_hour]
    return weight * _WEEKEND if local.tm_wday >= 5 else weight


def machine_weight(moment: float) -> float:
    """Machines follow the people who use them, on top of a steady base load."""
    return 0.5 + 0.5 * people_weight(moment)


def added_up(values: Iterable[float]) -> float:
    """The values added one after the other, from the first. Not `sum`: from Python
    3.12 that corrects the rounding of each step, so its last digit can differ from
    what older versions give, and the demo data is the same on every version."""
    whole = 0.0
    for value in values:
        whole += value
    return whole


def spread(rng: Any, period: Period, total: int,
           weight: Callable[[float], float]) -> List[float]:
    """`total` event times in the period, sorted, denser where `weight` is higher."""
    hours = period.hours()
    weights = [weight((start + end) / 2.0) * (end - start) / float(HOUR)
               for start, end in hours]
    whole = added_up(weights) or 1.0
    out: List[float] = []
    carry = 0.0
    for (start, end), share in zip(hours, weights):
        carry += total * share / whole
        count = int(carry)
        carry -= count
        chunk = [start + rng.random() * (end - start) for _ in range(count)]
        chunk.sort()
        out.extend(chunk)
    return out


def _stamp(moment: float) -> str:
    # Numeric UTC fields need no locale lookup for each generated event.
    return "%04d-%02d-%02dT%02d:%02d:%02d" % time.gmtime(moment)[:6]


def iso(moment: float) -> str:
    """`2026-12-20T10:02:11Z`."""
    return _stamp(moment) + "Z"


def iso_millis(moment: float) -> str:
    """`2026-12-20T10:02:11.314Z`."""
    whole = int(moment)
    return "%s.%03dZ" % (_stamp(whole),
                         int((moment - whole) * 1000))


def iso_micros(moment: float) -> str:
    whole = int(moment)
    return "%s.%06dZ" % (_stamp(whole),
                         int((moment - whole) * 1000000))


def iso_nanos(moment: float) -> str:
    whole = int(moment)
    return "%s.%09dZ" % (_stamp(whole),
                         int((moment - whole) * 1000000) * 1000)


def folders(moment: float, hour: bool = False, minute: bool = False) -> str:
    """`2026/12/20`, with `/10` and `/05` when asked for."""
    utc = time.gmtime(moment)
    path = "%04d/%02d/%02d" % utc[:3]
    if hour or minute:
        path += "/%02d" % utc.tm_hour
    if minute:
        path += "/%02d" % utc.tm_min
    return path


def gz(data: bytes) -> bytes:
    """Gzip with no file name and no time in the header, so equal input gives equal bytes."""
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=buffer, mode="wb", compresslevel=6, mtime=0) as out:
        out.write(data)
    return buffer.getvalue()


def dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


class Raw(str):
    """A line that is written to a file as it stands, not as a JSON object: a record the
    reader cannot use, such as a line cut off half way. It is no event."""


def ndjson(records: Iterable[Any]) -> bytes:
    """One JSON object per line; a `Raw` line as it stands."""
    return "".join((record if isinstance(record, Raw) else dumps(record)) + "\n"
                   for record in records).encode("utf-8")


def by_hour(records: Sequence[Tuple[float, Any]]) -> Iterator[Tuple[int, List[Tuple[float, Any]]]]:
    """Group `(time, record)` pairs, already sorted, by UTC hour."""
    return by_span(records, HOUR)


def by_span(records: Sequence[Tuple[float, Any]],
            seconds: int) -> Iterator[Tuple[int, List[Tuple[float, Any]]]]:
    current: Optional[int] = None
    chunk: List[Tuple[float, Any]] = []
    for moment, record in records:
        slot = int(moment) // seconds * seconds
        if slot != current:
            if chunk:
                yield current, chunk            # type: ignore[misc]
            current, chunk = slot, []
        chunk.append((moment, record))
    if chunk:
        yield current, chunk                    # type: ignore[misc]


class Output(object):
    """Writes objects below `root` and keeps a list of them.

    `files` holds one entry per object: key, source, events, bytes, first and last event
    time and the time the object would have been delivered (also the file's mtime).
    """

    def __init__(self, root: str, limit: Optional[float] = None) -> None:
        self.root = root
        self.limit = limit
        self.files: List[Dict[str, Any]] = []

    def put(self, source: str, key: str, data: bytes, events: int, first: float, last: float,
            delivered: float, malformed: int = 0) -> None:
        if self.limit is not None:
            delivered = min(delivered, self.limit)
        path = os.path.join(self.root, *key.split("/"))
        folder = os.path.dirname(path)
        if not os.path.isdir(folder):
            os.makedirs(folder)
        with open(path, "wb") as handle:
            handle.write(data)
        os.utime(path, (delivered, delivered))
        self.files.append({"key": key, "source": source, "events": events, "bytes": len(data),
                           "first": first, "last": last, "delivered": delivered,
                           "malformed": malformed})
