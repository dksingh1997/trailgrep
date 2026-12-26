"""Event counts over time for the bar chart above the results: `POST /v1/query/histogram`.

The bucket size is chosen so the range gives about 60 bars, from a list of sizes people
read easily (15 s, 1 m, 30 m, 3 h, 1 d ...), unless the caller names one. The counts
come from `| timechart span=<n>s count()` on the query's filter; its pipeline stages,
if any, are left out, because the chart shows the events the filter matches. Empty
buckets are returned with a count of 0, and bucket starts are whole multiples of the
bucket size in UTC.

Without a start (`start` written as `all`) the chart begins at the first matching event.
Finding it costs one or two more counts of the same kind, never a read of events: a
30-day timechart over the whole history gives the first month that has events, and,
unless the history is so long that a month is less than one bar, a 12-hour timechart
over that month gives the half-day. The caller's data scope applies to those as to any
query, so the start never shows more than the caller could find by searching.

`more` is true when events that match are not in the counts: a scan limit stopped the
query. The counts are then a floor, `exact` is false and a note says so.
"""

import math
from typing import Any, Dict, List, Optional, Tuple

from ..core.timeutil import TimeError, parse_rfc3339
from ..query import ast
from .errors import bad_request
from .timerange import rfc3339

__all__ = ["choose_span", "histogram", "span_text", "NICE_SPANS", "DEFAULT_BARS", "MAX_BARS",
           "MAX_BUCKETS", "PROBE_SPAN", "REFINE_SPAN", "CUT_NOTE"]

DEFAULT_BARS = 60
MAX_BARS = 500
MAX_BUCKETS = 2000   # with a bucket size the caller chose
CUT_NOTE = ("The query stopped before it had read every matching event, so the counts are a "
            "floor; narrow the time range or add a filter.")

MINUTE, HOUR, DAY = 60, 3600, 86400
PROBE_SPAN = 30 * DAY     # the first look for where the history begins
REFINE_SPAN = 12 * HOUR   # the second, inside the first month that has events
NICE_SPANS = [1, 2, 5, 10, 15, 30,
              MINUTE, 2 * MINUTE, 5 * MINUTE, 10 * MINUTE, 15 * MINUTE, 30 * MINUTE,
              HOUR, 2 * HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR,
              DAY, 2 * DAY, 3 * DAY, 7 * DAY, 14 * DAY, 30 * DAY, 60 * DAY, 90 * DAY,
              180 * DAY, 365 * DAY]


def choose_span(start: int, end: int, bars: int = DEFAULT_BARS) -> int:
    """The smallest easy-to-read bucket size, in seconds, that covers `[start, end)` in
    at most `bars` buckets. Neighbouring sizes differ by a factor of 2.5 at most, so the
    chart has between 40% of `bars` and `bars` (fewer only for a range under `bars`
    seconds, where one bucket is one second)."""
    length = max(int(end) - int(start), 1)
    exact = length / float(max(int(bars), 1))
    for span in NICE_SPANS:
        if span >= exact:
            return span
    return int(math.ceil(exact / DAY)) * DAY


def span_text(seconds: int) -> str:
    """`1800` -> `30m`, for display."""
    for unit, size in (("d", DAY), ("h", HOUR), ("m", MINUTE)):
        if seconds % size == 0:
            return "%d%s" % (seconds // size, unit)
    return "%ds" % seconds


def _counts(app: Any, request: Any, parsed: Any, span: int, start: Optional[int], end: int,
            max_scan: Any) -> Tuple[Dict[int, int], Dict[str, Any]]:
    """`(count by bucket start, meta)` of `| timechart span=<span>s count()` on the filter."""
    from ..query import format_query
    count = ast.Agg("count", None, None, "count")
    chart = ast.Query(parsed.filter, (ast.Timechart(span, (count,), None),), parsed.indexes,
                      parsed.lets)
    result = app.query(request, format_query(chart), start, end, max_scan=max_scan,
                       source=getattr(request, "source", "api"))
    counts = {}  # type: Dict[int, int]
    for row in result.rows or []:
        try:
            moment = int(parse_rfc3339(str(row[0])).timestamp())
        except (TimeError, ValueError):
            continue
        counts[moment - moment % span] = counts.get(moment - moment % span, 0) + int(row[1] or 0)
    return counts, result.meta or {}


def _first_event(app: Any, request: Any, parsed: Any, end: int, bars: int, max_scan: Any,
                 probes: List[Dict[str, Any]]) -> Optional[int]:
    """The start of the first bucket that holds a matching event before `end`: a 30-day
    bucket, or a 12-hour one when that is worth a second look. None when nothing matches.
    The meta of each query made is added to `probes`."""
    counts, meta = _counts(app, request, parsed, PROBE_SPAN, None, end, max_scan)
    probes.append(meta)
    filled = [moment for moment, count in counts.items() if count]
    if not filled:
        return None
    first = max(min(filled), 0)
    if choose_span(first, end, bars) >= PROBE_SPAN:
        return first    # a bar is a month or more: the month is exact enough
    counts, meta = _counts(app, request, parsed, REFINE_SPAN, first,
                           min(first + PROBE_SPAN, end), max_scan)
    probes.append(meta)
    filled = [moment for moment, count in counts.items() if count]
    return max(min(filled), first) if filled else first


def histogram(app: Any, request: Any, text: str, start: Optional[int], end: Optional[int],
              bars: int = DEFAULT_BARS, max_scan: Any = None,
              span: Optional[int] = None) -> Dict[str, Any]:
    """Counts per bucket for the filter of `text` over `[start, end)` (epoch seconds).
    Without `end` the range runs to now. Without `start` it begins at the first matching
    event (see the module docstring), or a day before `end` when nothing matches. `span`
    is a bucket size in seconds the caller chose; without it the size is picked for
    about `bars` buckets.

    Returns `span_seconds`, `start`, `end`, `total`, `exact` (false when the counts may
    be short: the scan stopped early or the engine's answer was not exact), `more`
    (events that match are missing from the counts) and `buckets`, each
    `{"t": <bucket start>, "count": n}`, plus `span_text` and the query's `meta`."""
    from ..query import parse
    if end is None:
        end = int(math.ceil(app.now()))
    if start is not None and start >= end:
        raise bad_request("`start` must be before `end`.", "start")
    parsed = parse(text)
    probes = []  # type: List[Dict[str, Any]]
    if start is None:
        start = _first_event(app, request, parsed, end, bars, max_scan, probes)
        if start is None:
            start = end - DAY
    if span is None:
        span = choose_span(start, end, bars)
    else:
        span = int(span)
        if span < 1:
            raise bad_request("`span_seconds` must be at least 1.", "span_seconds")
        if (end - (start - start % span)) / float(span) > MAX_BUCKETS:
            raise bad_request("`span_seconds` of %d gives more than %d buckets for this time "
                              "range. Use a larger bucket or a shorter range."
                              % (span, MAX_BUCKETS), "span_seconds")
    counts, found = _counts(app, request, parsed, span, start, end, max_scan)
    buckets = []  # type: List[Dict[str, Any]]
    moment = start - start % span
    while moment < end:
        buckets.append({"t": rfc3339(moment), "count": counts.get(moment, 0)})
        moment += span
    meta = dict(found, notes=list(found.get("notes") or []))
    meta.setdefault("engine_queries", 0)
    for probe in probes:  # the queries that found the start count towards the cost
        for name in ("engine_queries", "engine_ms", "total_ms", "scanned"):
            meta[name] = (meta.get(name) or 0) + (probe.get(name) or 0)
        meta["partial"] = bool(meta.get("partial")) or bool(probe.get("partial"))
        meta["exact"] = bool(meta.get("exact", True)) and bool(probe.get("exact", True))
    # A timechart is a table, so the executor never sets `more` on it. Here it means:
    # events that match are not in the counts.
    cut = bool(meta.get("more")) or bool(meta.get("partial"))
    meta["more"] = cut
    # The executor's own note names what stopped a read; this one is for when it left none.
    if cut and not (found.get("partial") and meta["notes"]):
        meta["notes"].append(CUT_NOTE)
    return {"span_seconds": span, "span_text": span_text(span),
            "start": rfc3339(start), "end": rfc3339(end),
            "total": sum(bucket["count"] for bucket in buckets),
            "exact": bool(meta.get("exact", True)) and not meta.get("partial")
            and not meta.get("approximate"),
            "more": cut,
            "buckets": buckets, "meta": meta}
