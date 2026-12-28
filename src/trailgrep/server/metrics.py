"""The server's own measurements, in the Prometheus text format.

    metrics = Metrics()
    metrics.inc("trailgrep_http_requests_total", {"method": "GET", "route": "/v1/rules",
                                               "status": "200"})
    metrics.observe("trailgrep_http_request_duration_seconds", {"route": "/v1/rules"}, 0.012)
    metrics.add_collector(lambda: [Sample("trailgrep_engine_up", "gauge", "...", [({}, 1)])])
    text = metrics.render()          # what `GET /metrics` sends

Counters and histograms are kept in memory and start at zero when the server starts.
Collectors are called when the page is rendered, for values that are read rather than
counted (the scheduler's lag, whether the engine answers, counts in the store). A
collector that raises is left out and named in `trailgrep_metrics_collector_errors_total`,
so one broken reading never empties the page.

Label values are bounded by the caller: routes are labelled by their pattern
(`/v1/rules/{id}`), never by the path that was sent.
"""

import math
import threading
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

__all__ = ["Metrics", "Sample", "CONTENT_TYPE", "DURATION_BUCKETS", "METRICS",
           "escape_label", "format_value", "page", "PATH"]

#: Where the page is served.
PATH = "/metrics"

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
DURATION_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)
#: The most label sets one metric keeps. Past it new sets are counted under
#: `{overflow="true"}` so a bug in a caller cannot grow memory without bound.
MAX_SERIES = 5000

Labels = Tuple[Tuple[str, str], ...]

#: name -> (type, help). Every counter and histogram the server writes is declared here,
#: so the page shows it (as zero) before the first event and the documentation can list it.
METRICS = {
    "trailgrep_http_requests_total": (
        "counter", "API and web app requests answered, by method, route pattern and status."),
    "trailgrep_http_request_duration_seconds": (
        "histogram", "Seconds from reading a request to having its response, by method "
                     "and route pattern."),
    "trailgrep_http_requests_rate_limited_total": (
        "counter", "Requests answered 429 because a rate limit was reached, by bucket."),
    "trailgrep_http_idempotent_replays_total": (
        "counter", "POST requests answered from a stored response because their "
                   "Idempotency-Key was seen before."),
    "trailgrep_ingest_bytes_total": ("counter", "Bytes of events parsed and written to an index."),
    "trailgrep_ingest_events_total": ("counter", "Events parsed and written to an index."),
    "trailgrep_collected_bytes_total": (
        "counter", "Bytes received by collectors and push receivers."),
    "trailgrep_collected_events_total": (
        "counter", "Events received by collectors and push receivers."),
    "trailgrep_queries_total": ("counter", "Queries run, by source and outcome."),
    "trailgrep_query_duration_seconds": ("histogram", "Seconds a query took, by source."),
    "trailgrep_query_events_scanned_total": ("counter", "Events read by queries."),
    "trailgrep_query_bytes_scanned_total": (
        "counter", "Bytes read by queries, where the engine or its index statistics say."),
    "trailgrep_audit_events_total": ("counter", "Audit events recorded, by outcome."),
    "trailgrep_audit_write_failures_total": (
        "counter", "Audit events that could not be written to the store."),
    "trailgrep_usage_events_lost_total": ("counter", "Usage events that could not be recorded."),
    "trailgrep_metrics_collector_errors_total": (
        "counter", "Readings left off this page because their collector failed, by collector."),
}  # type: Dict[str, Tuple[str, str]]


class Sample(object):
    """What a collector returns for one metric: its name, type, help and values."""

    __slots__ = ("name", "kind", "help", "values")

    def __init__(self, name: str, kind: str, help: str,
                 values: Sequence[Tuple[Mapping[str, Any], Any]]):
        self.name = name
        self.kind = kind
        self.help = help
        self.values = list(values)


def escape_label(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def format_value(value: Any) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    number = float(value)
    if math.isnan(number):
        return "NaN"
    if math.isinf(number):
        return "+Inf" if number > 0 else "-Inf"
    if number == int(number) and abs(number) < 1e15:
        return "%d" % int(number)
    return repr(number)


def _key(labels: Optional[Mapping[str, Any]]) -> Labels:
    return tuple(sorted((str(name), str(value)) for name, value in (labels or {}).items()
                        if value is not None))


def _shown(labels: Iterable[Tuple[str, str]]) -> str:
    parts = ['%s="%s"' % (name, escape_label(value)) for name, value in labels]
    return "{%s}" % ",".join(parts) if parts else ""


class Metrics(object):
    """Counters, histograms and collectors behind one lock."""

    def __init__(self, buckets: Sequence[float] = DURATION_BUCKETS, *, standard: bool = True):
        self.buckets = tuple(sorted(float(bound) for bound in buckets))
        self._lock = threading.Lock()
        self._counters = {}  # type: Dict[str, Dict[Labels, float]]
        self._histograms = {}  # type: Dict[str, Dict[Labels, List[float]]]
        self._declared = dict(METRICS) if standard else {
            "trailgrep_metrics_collector_errors_total": METRICS["trailgrep_metrics_collector_errors_total"]
        }
        self._collectors = []  # type: List[Tuple[str, Callable[[], Iterable[Sample]]]]

    # -- writing ---------------------------------------------------------------------

    def declare(self, name: str, kind: str, help: str) -> None:
        """Name a metric this registry did not know. Counters and histograms only."""
        if kind not in ("counter", "histogram"):
            raise ValueError("declare a counter or a histogram; a gauge comes from a collector")
        with self._lock:
            self._declared[name] = (kind, help)

    def _series(self, table: Dict[str, Dict[Labels, Any]], name: str, key: Labels,
                empty: Callable[[], Any]) -> Any:
        series = table.setdefault(name, {})
        if key not in series:
            if len(series) >= MAX_SERIES:
                key = (("overflow", "true"),)
            if key not in series:
                series[key] = empty()
        return series, key

    def inc(self, name: str, labels: Optional[Mapping[str, Any]] = None,
            amount: float = 1) -> None:
        """Add to a counter. A negative or non-numeric amount is ignored."""
        try:
            amount = float(amount)
        except (TypeError, ValueError):
            return
        if not amount > 0:
            return
        with self._lock:
            series, key = self._series(self._counters, name, _key(labels), float)
            series[key] += amount

    def observe(self, name: str, labels: Optional[Mapping[str, Any]], value: float) -> None:
        """Add one observation to a histogram."""
        try:
            value = float(value)
        except (TypeError, ValueError):
            return
        if math.isnan(value) or value < 0:
            return
        width = len(self.buckets)
        with self._lock:
            series, key = self._series(self._histograms, name, _key(labels),
                                       lambda: [0.0] * (width + 2))
            cells = series[key]
            for position, bound in enumerate(self.buckets):
                if value <= bound:
                    cells[position] += 1
                    break
            cells[width] += 1          # the count
            cells[width + 1] += value  # the sum

    def add_collector(self, collect: Callable[[], Iterable[Sample]],
                      name: Optional[str] = None) -> None:
        """Call `collect()` on every render and add the samples it returns."""
        label = name or getattr(collect, "__name__", "collector")
        with self._lock:
            self._collectors.append((label, collect))

    # -- reading ---------------------------------------------------------------------

    def value(self, name: str, labels: Optional[Mapping[str, Any]] = None) -> float:
        """A counter's value (0 when it was never touched). With no labels: the sum of
        every label set. For tests and for the status page."""
        with self._lock:
            series = self._counters.get(name) or {}
            if labels is None:
                return float(sum(series.values()))
            return float(series.get(_key(labels), 0.0))

    def count(self, name: str, labels: Optional[Mapping[str, Any]] = None) -> int:
        """How many observations a histogram holds (every label set without `labels`)."""
        width = len(self.buckets)
        with self._lock:
            series = self._histograms.get(name) or {}
            if labels is None:
                return int(sum(cells[width] for cells in series.values()))
            cells = series.get(_key(labels))
            return int(cells[width]) if cells else 0

    def render(self) -> str:
        """The whole page: declared metrics, then what the collectors read."""
        with self._lock:
            declared = dict(self._declared)
            counters = {name: dict(series) for name, series in self._counters.items()}
            histograms = {name: {key: list(cells) for key, cells in series.items()}
                          for name, series in self._histograms.items()}
            collectors = list(self._collectors)
        lines = []  # type: List[str]
        collected = []  # type: List[Sample]
        failed = {}  # type: Dict[str, int]
        for label, collect in collectors:
            try:
                collected.extend(list(collect() or []))
            except Exception:  # noqa: BLE001 - one reading must not empty the page
                failed[label] = failed.get(label, 0) + 1
        for label, count in failed.items():
            self.inc("trailgrep_metrics_collector_errors_total", {"collector": label}, count)
            series = counters.setdefault("trailgrep_metrics_collector_errors_total", {})
            key = _key({"collector": label})
            series[key] = series.get(key, 0.0) + count
        for name in sorted(set(declared) | set(counters) | set(histograms)):
            kind, text = declared.get(name, ("histogram" if name in histograms else "counter",
                                             name))
            lines.append("# HELP %s %s" % (name, _help(text)))
            lines.append("# TYPE %s %s" % (name, kind))
            if kind == "histogram":
                self._render_histogram(lines, name, histograms.get(name) or {})
                continue
            series = counters.get(name) or {}
            if not series:
                lines.append("%s 0" % name)
            for key in sorted(series):
                lines.append("%s%s %s" % (name, _shown(key), format_value(series[key])))
        seen = set(declared) | set(counters) | set(histograms)
        for sample in sorted(collected, key=lambda item: item.name):
            if sample.name in seen:
                continue  # a collector may not shadow a counter
            seen.add(sample.name)
            lines.append("# HELP %s %s" % (sample.name, _help(sample.help)))
            lines.append("# TYPE %s %s" % (sample.name, sample.kind))
            if sample.kind == "histogram":
                # Observations made by worker processes are already counted by bucket.
                self._render_histogram(lines, sample.name, {
                    _key(labels): cells for labels, cells in sample.values
                })
                continue
            for labels, value in sample.values:
                if value is None:
                    continue
                lines.append("%s%s %s" % (sample.name, _shown(_key(labels)),
                                          format_value(value)))
        return "\n".join(lines) + "\n"

    def _render_histogram(self, lines: List[str], name: str,
                          series: Dict[Labels, List[float]]) -> None:
        width = len(self.buckets)
        for key in sorted(series):
            cells = series[key]
            running = 0.0
            for position, bound in enumerate(self.buckets):
                running += cells[position]
                lines.append("%s_bucket%s %s" % (
                    name, _shown(key + (("le", format_value(bound)),)), format_value(running)))
            lines.append("%s_bucket%s %s" % (name, _shown(key + (("le", "+Inf"),)),
                                             format_value(cells[width])))
            lines.append("%s_sum%s %s" % (name, _shown(key), repr(float(cells[width + 1]))))
            lines.append("%s_count%s %s" % (name, _shown(key), format_value(cells[width])))


def _help(text: str) -> str:
    return str(text).replace("\\", "\\\\").replace("\n", " ")


def page(registry: "Metrics") -> Any:
    """The response of `GET /metrics`: the rendered page, never cached."""
    from trailgrep.api import Response
    return Response.text(registry.render(), content_type=CONTENT_TYPE,
                         headers=[("Cache-Control", "no-store")])
