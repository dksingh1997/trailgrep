"""The delay of a connection: how long after data became available Trailgrep indexed it.

"Available" depends on how the source connects, and is named in `basis`:

    object_modified  files in a bucket or folder: the object's last-modified time
    notification     the same, when the notification carries its own time
    vendor_publish   API pull: the time the vendor says it published the record, for
                     the sources whose records carry one (`PUBLISHED`)
    event_time       API pull without a publish time: the event's own time plus the
                     delay that is normal for that vendor (`VENDOR_DELAY`)
    received         push and streams: the moment Trailgrep received the events

The age of an event says nothing by itself. A file of last week's events that was
written a minute ago and indexed now is on time. So three kinds of reading are never
measured: a backfill, a new connection's first read of data that was already there
(the newest existing file, the first poll's look back) and anything written straight
into the store or the engine (the demo seed).

Measurements are kept per connection in windows of 15 minutes
(`RuntimeState.add_delay`). `figure` turns them into what the health view shows:

    {"p50": 41.2, "p95": 97.0, "measured_events": 1840, "window": "15m",
     "window_start": "2026-12-24T10:15:00Z", "basis": "object_modified",
     "expected_seconds": 900.0, "sustained": false}

`sustained` is what makes a connection `delayed`: the two newest measured windows both
have a 95th percentile above `expected_seconds`, and both started in the last three
hours. One late window, for example after a pause, is not an alarm.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.core import TimeError, parse_rfc3339

from .metering import rfc3339
from .state import DELAY_WINDOW, percentile, window_of

#: A delay below this is never a warning, whatever the source.
FLOOR_SECONDS = 900.0
#: Both windows of a sustained delay must have started within this many seconds.
SUSTAIN_SECONDS = 3 * 3600.0
#: The health view shows the newest window measured within this many seconds.
SHOWN_SECONDS = 24 * 3600.0
WINDOW_LABEL = "15m"

OBJECT_MODIFIED = "object_modified"
NOTIFICATION = "notification"
VENDOR_PUBLISH = "vendor_publish"
EVENT_TIME = "event_time"
RECEIVED = "received"

#: Seconds that normally pass between an event and the moment the vendor's API serves
#: it, as each vendor's public documentation describes it. Approximate. Used for pull
#: sources whose records carry no publish time, and as the level below which a delay is
#: expected. A source that is not listed gets `DEFAULT_VENDOR_DELAY`.
VENDOR_DELAY = {
    "snowflake:login": 2 * 3600.0,
    "snowflake:access": 3 * 3600.0,
    "snowflake:query": 45 * 60.0,
    "m365:audit": 90 * 60.0,
    "google:workspace": 2 * 3600.0,
    "entra:signin": 15 * 60.0,
    "entra:audit": 15 * 60.0,
}
DEFAULT_VENDOR_DELAY = 300.0
#: Seconds within which Trailgrep normally reads data that is there, per way of connecting.
METHOD_DELAY = {"s3": 300.0, "push": 60.0, "stream": 60.0}

#: Pull sources whose records say when the vendor published them, apart from when the
#: event happened: the dotted path of that time in the record.
PUBLISHED = {
    "google:alerts": "createTime",
    "sophos:events": "created_at",
    "sophos:alerts": "created_at",
}


def vendor_delay(source_type: str) -> float:
    """The normal seconds between an event and its availability at the vendor's API."""
    return float(VENDOR_DELAY.get(str(source_type or ""), DEFAULT_VENDOR_DELAY))


def expected_seconds(source_type: str, method: str) -> float:
    """The delay above which a connection of this kind is late: the source's normal
    delivery delay, and never less than `FLOOR_SECONDS`."""
    normal = vendor_delay(source_type) if method == "pull" else METHOD_DELAY.get(method, 0.0)
    return max(FLOOR_SECONDS, float(normal))


def _epoch(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        return number / 1000.0 if number > 1e11 else number   # milliseconds or seconds
    if isinstance(value, str) and value:
        try:
            return parse_rfc3339(value).timestamp()
        except TimeError:
            return None
    return None


def published_reader(source_type: str) -> Optional[Callable[[Mapping[str, Any]], Optional[float]]]:
    """A function that reads the vendor's publish time from one record of this source,
    or None when its records carry none."""
    path = PUBLISHED.get(str(source_type or ""))
    if not path:
        return None
    parts = path.split(".")

    def read(event: Mapping[str, Any]) -> Optional[float]:
        value: Any = event
        for part in parts:
            if not isinstance(value, Mapping):
                return None
            value = value.get(part)
        return _epoch(value)
    return read


def pull_samples(times: Sequence[Tuple[Optional[float], Optional[float]]], now: float,
                 source_type: str, live_since: Optional[float]
                 ) -> Tuple[List[float], str, int]:
    """Delay samples of polled events.

    times: `(event time, vendor publish time)` per sampled event, either may be None.
    live_since: when the connection was created, on the clock `now` is on; data that
        was available before then was already there and is not measured.
    Returns `(seconds per measured event, basis, events looked at)`.
    """
    normal = vendor_delay(source_type)
    samples: List[float] = []
    basis = EVENT_TIME
    for happened, published in times:
        if published is not None:
            available, basis = published, VENDOR_PUBLISH
        elif happened is not None:
            available = happened + normal
        else:
            continue
        if live_since is not None and available < live_since:
            continue
        samples.append(max(0.0, now - available))
    return samples, basis, len(times)


def _over(window: Mapping[str, Any], limit: float) -> bool:
    high = percentile(list(window.get("samples") or []), 0.95)
    return high is not None and high > limit


def figure(windows: Sequence[Mapping[str, Any]], now: float,
           expected: float) -> Optional[Dict[str, Any]]:
    """The delay of a connection as the health view shows it, or None when no
    live-tailed data was measured in the last day.

    windows: rows of `RuntimeState.delay_windows`, oldest first.
    """
    measured = [row for row in windows if row.get("samples")
                and int(row["window"]) >= window_of(now - SHOWN_SECONDS)
                and int(row["window"]) <= window_of(now)]
    if not measured:
        return None
    newest = measured[-1]
    samples = list(newest["samples"])
    recent = [row for row in measured[-2:]
              if int(row["window"]) >= window_of(now - SUSTAIN_SECONDS)]
    sustained = len(recent) == 2 and all(_over(row, expected) for row in recent)
    return {"p50": percentile(samples, 0.5), "p95": percentile(samples, 0.95),
            "measured_events": int(newest.get("events") or 0), "window": WINDOW_LABEL,
            "window_start": rfc3339(int(newest["window"]) * DELAY_WINDOW),
            "basis": newest.get("basis") or None, "expected_seconds": float(expected),
            "sustained": sustained}


def day(windows: Sequence[Mapping[str, Any]], now: float
        ) -> Tuple[Optional[float], Optional[float]]:
    """`(median, 95th percentile)` of the delays measured in the last 24 hours."""
    found: List[float] = []
    for row in windows:
        if window_of(now - SHOWN_SECONDS) <= int(row["window"]) <= window_of(now):
            found.extend(row.get("samples") or [])
    return percentile(found, 0.5), percentile(found, 0.95)


__all__ = ["DEFAULT_VENDOR_DELAY", "EVENT_TIME", "FLOOR_SECONDS", "METHOD_DELAY",
           "NOTIFICATION", "OBJECT_MODIFIED", "PUBLISHED", "RECEIVED", "SUSTAIN_SECONDS",
           "VENDOR_DELAY", "VENDOR_PUBLISH", "WINDOW_LABEL", "day", "expected_seconds",
           "figure", "published_reader", "pull_samples", "vendor_delay"]
