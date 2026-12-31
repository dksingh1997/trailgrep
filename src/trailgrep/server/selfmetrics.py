"""The readings on the metrics page that are read when the page is asked for, not
counted as things happen: the scheduler's lag, whether the engine answers, alerts and
deliveries in the store, the audit backlog, free disk space.

    register_collectors(app)        # called once by `App`

Each collector is cheap or remembers its answer for a few seconds, because a scraper
asks every 15 seconds or so and must never slow the server down. The engine is not
called here: its state is the one the platform monitor (`trailgrep.health.platform`) or the
health service last saw, and one direct check is made only when neither has run yet.
"""

import shutil
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from .metrics import Sample

__all__ = ["register_collectors", "scheduler_lag", "sysindex_samples", "CACHE_SECONDS",
           "DELIVERY_STATES"]

CACHE_SECONDS = 15.0
DELIVERY_STATES = ("delivered", "failed", "retrying", "skipped")
ALERT_STATES = ("open", "acknowledged", "closed")


def scheduler_lag(scheduler: Any, now: float) -> Tuple[float, List[Tuple[str, float]]]:
    """`Scheduler.lag(now)`, or no lag for a scheduler that cannot say."""
    lag = getattr(scheduler, "lag", None)
    if not callable(lag):
        return 0.0, []
    return lag(now)


class _Cached(object):
    """Remembers what a slow reading returned for a few seconds of the app's clock."""

    def __init__(self, app: Any, read: Callable[[], Any], seconds: float = CACHE_SECONDS):
        self.app = app
        self.read = read
        self.seconds = seconds
        self._lock = threading.Lock()
        self._at = None  # type: Optional[float]
        self._value = None  # type: Any

    def __call__(self) -> Any:
        now = self.app.now()
        with self._lock:
            if self._at is None or now < self._at or now - self._at >= self.seconds:
                self._value = self.read()
                self._at = now
            return self._value


def _engine_up(app: Any) -> Optional[int]:
    """1 when the engine answered its last check, 0 when it did not, None when nothing
    has checked it and it cannot be asked."""
    monitor = getattr(app.services.get("health"), "platform", None)
    state = getattr(monitor, "engine_reachable", None)
    if state is not None:
        return 1 if state else 0
    engine = getattr(app, "engine", None)
    if engine is None:
        return None
    # Waited for no longer than `TRAILGREP_HEALTH_ENGINE_SECONDS`: an engine that
    # hangs is not up, and the page answers.
    from trailgrep.health.probe import NotAsked, engine_answers
    try:
        return 0 if engine_answers(app) else 1
    except NotAsked:            # no thread for the call: there is no reading
        return None


def sysindex_samples(app: Any) -> List[Sample]:
    """What the writer of the built-in indexes holds and waits for, by index: the
    readings of `trailgrep.sysindex.writer.Writer.stats`. Nothing when the service is
    not loaded. It reads counters in memory and asks the engine nothing."""
    service = getattr(app, "services", {}).get("sysindex")
    stats = getattr(service, "stats", None)
    if not callable(stats):
        return []
    indexes = sorted((stats().get("indexes") or {}).items())
    if not indexes:
        return []

    def per_index(key: str) -> List[Tuple[Dict[str, str], Any]]:
        return [({"index": name}, entry.get(key) or 0) for name, entry in indexes]

    return [
        Sample("trailgrep_sysindex_buffered_events", "gauge",
               "Events of a built-in index that are not written yet: buffered, with "
               "the engine, or held.", per_index("buffered")),
        Sample("trailgrep_sysindex_held_events", "gauge",
               "Events of requests the engine cannot say the outcome of; they are held "
               "and not sent again.", per_index("held")),
        Sample("trailgrep_sysindex_request_seconds", "gauge",
               "Seconds the engine request of a built-in index that is out now has been "
               "out; 0 when none is.", per_index("waiting_seconds")),
        Sample("trailgrep_sysindex_stalls_total", "counter",
               "Times the writer stopped waiting for a request the engine did not "
               "answer in time.", per_index("stalls")),
        Sample("trailgrep_sysindex_timeouts_total", "counter",
               "Times a pass ran out of its total time before everything of a "
               "built-in index was written; the writing goes on behind it.",
               per_index("timeouts")),
        Sample("trailgrep_sysindex_dropped_events_total", "counter",
               "Events dropped because the buffer of a built-in index was full.",
               per_index("dropped")),
    ]


def register_collectors(app: Any) -> None:
    """Add the server's read-time samples to `app.metrics`."""
    from ..cluster import telemetry
    from ..cluster.node_samples import resources

    metrics = app.metrics
    metrics.add_collector(telemetry.event_samples, "events")
    metrics.add_collector(lambda: resources("planner", app.config.get("data_dir")), "resources")

    def limits() -> List[Sample]:
        # Source the values at scrape time, including any reduction due to pressure.
        gate = app.search_admission
        bound = gate.config["search_max_concurrent"]
        effective = max(1, bound // 2) if telemetry.pressure() else bound
        with gate.condition:
            pending = gate.pending_bytes
        return [Sample("trailgrep_search_" + name, "gauge", help_text, [({}, value)])
                for name, value, help_text in (
                    ("capacity", bound, "Configured API query slots."),
                    ("effective_capacity", effective, "API query slots after pressure checks."),
                    ("queue_capacity", gate.config["search_queue_size"], "API waiting slots."),
                    ("queue_byte_capacity", gate.config["search_max_queue_bytes"],
                     "Maximum bytes of waiting query text."),
                    ("queued_bytes", pending, "Bytes of query text waiting for admission."))]

    metrics.add_collector(limits, "admission")

    def build() -> List[Sample]:
        from .app import VERSION
        return [
            Sample("trailgrep_build_info", "gauge", "Always 1; the version is the label.",
                   [({"version": VERSION}, 1)]),
            Sample("trailgrep_uptime_seconds", "gauge", "Seconds since the server started.",
                   [({}, max(0.0, app.now() - app.started_at))]),
        ]

    def scheduler() -> List[Sample]:
        found = app.scheduler
        worst, lags = scheduler_lag(found, app.now())
        jobs = list(found.jobs)
        return [
            Sample("trailgrep_scheduler_running", "gauge",
                   "1 when the scheduler thread is alive, 0 when it is not.",
                   [({}, 1 if found.running else 0)]),
            Sample("trailgrep_scheduler_lag_seconds", "gauge",
                   "The longest any job has been due without starting, or has run past "
                   "its interval.", [({}, worst)]),
            Sample("trailgrep_scheduler_job_lag_seconds", "gauge",
                   "The same, for each job.", [({"job": name}, lag) for name, lag in lags]),
            Sample("trailgrep_scheduler_job_runs_total", "counter", "Runs of each job.",
                   [({"job": job.name}, job.runs) for job in jobs]),
            Sample("trailgrep_scheduler_job_failures_total", "counter",
                   "Runs of each job that raised.",
                   [({"job": job.name}, job.failures) for job in jobs]),
            Sample("trailgrep_scheduler_job_skipped_total", "counter",
                   "Times a job came due while its last run was still going.",
                   [({"job": job.name}, job.skipped) for job in jobs]),
            Sample("trailgrep_scheduler_loop_errors_total", "counter",
                   "Passes of the scheduler's loop that raised, jobs a pass could not "
                   "look at, and times the loop ended and was started again.",
                   [({}, getattr(found, "loop_errors", 0))]),
            Sample("trailgrep_scheduler_expected", "gauge",
                   "1 when this process is meant to run the scheduler: it holds the "
                   "worker lease and the scheduler is not turned off.",
                   [({}, 1 if getattr(found, "expected", False) else 0)]),
            Sample("trailgrep_scheduler_start_failures_total", "counter",
                   "Starts of the scheduler's thread that the system refused. It is "
                   "asked for again until it runs.",
                   [({}, getattr(found, "start_failures", 0))]),
        ]

    def watchdog() -> List[Sample]:
        # The platform watchdog of the health service (`trailgrep.health.platform`); a
        # server without that service has none, and the page then leaves these out.
        found = getattr(app.services.get("health"), "platform", None)
        if found is None:
            return []
        return [
            Sample("trailgrep_platform_watchdog_running", "gauge",
                   "1 when the thread of the platform watchdog is alive, 0 when it is not.",
                   [({}, 1 if getattr(found, "watching", False) else 0)]),
            Sample("trailgrep_platform_watchdog_expected", "gauge",
                   "1 when this process is meant to run the platform watchdog: it holds "
                   "the worker lease.",
                   [({}, 1 if getattr(found, "wanted", False) else 0)]),
            Sample("trailgrep_platform_watchdog_start_failures_total", "counter",
                   "Starts of the watchdog's thread that the system refused. It is asked "
                   "for again until it runs.",
                   [({}, getattr(found, "start_failures", 0))]),
        ]

    def query_jobs() -> List[Sample]:
        # Counted by the manager of the query jobs (`trailgrep.queryapi.jobs`); a
        # server that has run no query has none, and the page then leaves these out.
        health = getattr(getattr(app.services.get("queryapi"), "jobs", None), "health", None)
        if not callable(health):
            return []
        found = health()
        return [
            Sample("trailgrep_query_job_workers", "gauge",
                   "Worker threads of the query jobs that are alive.",
                   [({}, found["workers"])]),
            Sample("trailgrep_query_job_workers_missing", "gauge",
                   "Worker threads of the query jobs that should run and do not. Above "
                   "0 for longer than a beat: threads cannot be started.",
                   [({}, found["workers_missing"])]),
            Sample("trailgrep_query_job_worker_restarts_total", "counter",
                   "Worker threads of the query jobs that had ended and were replaced.",
                   [({}, found["workers_replaced"])]),
            Sample("trailgrep_query_job_worker_errors_total", "counter",
                   "Query jobs whose worker met an error nobody foresaw, and worker "
                   "threads that ended.", [({}, found["worker_errors"])]),
            Sample("trailgrep_query_job_store_errors_total", "counter",
                   "Reads and writes of a query job's record that failed.",
                   [({}, found["store_errors"])]),
            Sample("trailgrep_query_jobs_unsettled", "gauge",
                   "Query jobs that ended while the store took no write. They are "
                   "written at the next beat that reaches the store.",
                   [({}, found["unsettled"])]),
        ]

    metrics.add_collector(query_jobs, "query_jobs")

    # The case events that wait in the store to be sent (`trailgrep.server.casenotify`).
    from . import casenotify
    case_events = _Cached(app, lambda: casenotify.figures(app))
    metrics.add_collector(lambda: casenotify.samples(case_events()), "case_events")

    def delivery() -> List[Sample]:
        # The worker that sends alerts to the sinks (`trailgrep.detect.delivery`).
        found = getattr(app.services.get("detect"), "deliverer", None)
        if found is None:
            return []
        return [
            Sample("trailgrep_alert_delivery_worker_running", "gauge",
                   "1 when the thread that sends alerts to the sinks is alive.",
                   [({}, 1 if getattr(found, "running", False) else 0)]),
            Sample("trailgrep_alert_delivery_worker_expected", "gauge",
                   "1 when this process is meant to send alerts: it holds the worker "
                   "lease.", [({}, 1 if getattr(found, "expected", False) else 0)]),
            Sample("trailgrep_alert_delivery_worker_start_failures_total", "counter",
                   "Starts of the thread that sends alerts that the system refused. It "
                   "is asked for again until it runs.",
                   [({}, getattr(found, "start_failures", 0))]),
        ]

    metrics.add_collector(delivery, "delivery")

    def intake() -> List[Sample]:
        # The threads of the syslog intake (`trailgrep.intake.service`), in the process
        # that runs the listeners. A process that runs none leaves these out.
        state = getattr(app.services.get("intake"), "state", None)
        if not callable(state):
            return []
        found = state()
        flusher, listeners = found["flusher"], found["listeners"]
        samples = []  # type: List[Sample]
        if flusher["wanted"]:
            samples += [
                Sample("trailgrep_intake_flusher_running", "gauge",
                       "1 while the thread that stores buffered syslog lines runs, 0 "
                       "while it does not; the lines are then stored every few seconds.",
                       [({}, 1 if flusher["running"] else 0)]),
                Sample("trailgrep_intake_flusher_start_failures_total", "counter",
                       "Tries to start the thread that stores buffered syslog lines "
                       "that failed.", [({}, flusher["not_started"])]),
                Sample("trailgrep_intake_flusher_restarts_total", "counter",
                       "Times the thread that stores buffered syslog lines had ended "
                       "and another one was started.", [({}, flusher["restarts"])]),
            ]

        def per_listener(key: str) -> List[Tuple[Dict[str, str], Any]]:
            return [({"listener": item["id"], "protocol": item["protocol"]},
                     int(item[key])) for item in listeners]

        if listeners:
            samples += [
                Sample("trailgrep_intake_listener_listening", "gauge",
                       "1 while the port of a syslog listener is open and a thread "
                       "reads it, 0 while the listener is failed or its thread ended.",
                       per_listener("listening")),
                Sample("trailgrep_intake_listener_restarts_total", "counter",
                       "Times the thread of a syslog listener had ended and was "
                       "started again.", per_listener("restarts")),
                Sample("trailgrep_intake_listener_start_failures_total", "counter",
                       "Tries to start a syslog listener that failed: its port could "
                       "not be opened, its thread could not be started, or its "
                       "connection is gone.", per_listener("start_failures")),
            ]
        return samples

    metrics.add_collector(intake, "intake")

    engine_state = _Cached(app, lambda: _engine_up(app))

    def engine() -> List[Sample]:
        return [Sample("trailgrep_engine_up", "gauge",
                       "1 when the search engine answered its last check, 0 when it did "
                       "not.", [({}, engine_state())])]

    def integrity() -> List[Sample]:
        # Health refresh owns the IO. Scraping never initiates a full bucket survey.
        last = getattr(app, "index_verification", None)
        if not last:
            return []
        readings = {"integrity_ok": int(not (last["failed"] or last["unresolved"])),
                    "unverified": last["failed"], "unresolved_receipts": last["unresolved"],
                    "live_bytes": last["bytes"], "live_chunks": last["chunks"],
                    "live_segments": last["segments"], "live_events": last["events"],
                    "last_check_timestamp_seconds": last["checked_at"]}
        return [Sample("trailgrep_index_" + key, "gauge",
                       "Latest publication integrity survey, " + key.replace("_", " "),
                       [({}, value)]) for key, value in readings.items()]

    def readers() -> List[Sample]:
        # What the last look of a search found. A scrape asks no reader.
        known = getattr(getattr(app, "engine", None), "search_readers", None)
        found = known() if callable(known) else None
        if not found:
            return []
        samples = [
            Sample("trailgrep_search_reader_addresses", "gauge",
                   "Search node addresses named in the planner's settings.",
                   [({}, found["addresses"])]),
            Sample("trailgrep_search_readers_known", "gauge",
                   "Search nodes that answered the planner's last look: ready ones take "
                   "chunks, busy ones answered and take none for now.",
                   [({"state": "ready"}, found["ready"]), ({"state": "busy"}, found["busy"])]),
        ]
        if found["age"] is not None:
            samples.append(Sample("trailgrep_search_readers_look_age_seconds", "gauge",
                                  "Seconds since the planner last looked for its search "
                                  "nodes. A search makes the looks.", [({}, found["age"])]))
        return samples

    def read_store() -> Dict[str, Any]:
        store = app.store
        found = {"alerts": store.count("alerts"),
                 "alerts_by_status": [(state, store.count("alerts", {"status": state}))
                                      for state in ALERT_STATES],
                 "deliveries": [(state, store.count("deliveries", {"status": state}))
                                for state in DELIVERY_STATES],
                 "audit_backlog": store.audit_backlog()}  # type: Dict[str, Any]
        return found

    store_state = _Cached(app, read_store)

    def store() -> List[Sample]:
        found = store_state()
        deliveries = dict(found["deliveries"])
        return [
            Sample("trailgrep_alerts_raised_total", "counter",
                   "Alerts raised: the alerts in the store, whatever their status.",
                   [({}, found["alerts"])]),
            Sample("trailgrep_alerts", "gauge", "Alerts in the store, by status.",
                   [({"status": state}, count) for state, count in found["alerts_by_status"]]),
            Sample("trailgrep_sink_deliveries_total", "counter",
                   "Deliveries of alerts to sinks recorded in the store, by status.",
                   [({"status": state}, count) for state, count in found["deliveries"]]),
            Sample("trailgrep_sink_delivery_failures_total", "counter",
                   "Deliveries to sinks that failed for good.",
                   [({}, deliveries.get("failed", 0))]),
            Sample("trailgrep_audit_backlog_events", "gauge",
                   "Audit events that wait in the store to be indexed.",
                   [({}, found["audit_backlog"])]),
        ]

    def process() -> List[Sample]:
        audit = app.audit_state
        samples = [
            Sample("trailgrep_audit_writer_consecutive_failures", "gauge",
                   "Audit events lost in a row; 0 when the last one was written.",
                   [({}, audit["consecutive_failures"])]),
            Sample("trailgrep_usage_backlog_events", "gauge",
                   "Usage events that wait in memory to be indexed.",
                   [({}, len(app._usage_outbox))]),  # noqa: SLF001 - the app's own queue
            Sample("trailgrep_rate_limit_callers", "gauge",
                   "Callers the rate limiter remembers.", [({}, app.limiter.callers())]),
            Sample("trailgrep_idempotency_keys", "gauge",
                   "Idempotency keys held in memory.", [({}, len(app.idempotency))]),
            Sample("trailgrep_services", "gauge", "Services that are loaded.",
                   [({}, len(app.services))]),
        ]
        return samples

    def read_disk() -> Optional[Tuple[int, int]]:
        try:
            usage = shutil.disk_usage(app.config["data_dir"])
        except (OSError, KeyError, TypeError):
            return None
        return int(usage.free), int(usage.total)

    disk_state = _Cached(app, read_disk)

    def disk() -> List[Sample]:
        found = disk_state()
        if found is None:
            return []
        return [
            Sample("trailgrep_data_dir_free_bytes", "gauge",
                   "Free bytes on the disk that holds the data directory.", [({}, found[0])]),
            Sample("trailgrep_data_dir_total_bytes", "gauge",
                   "Size of the disk that holds the data directory.", [({}, found[1])]),
        ]

    for collect in (build, scheduler, watchdog, engine, store, process, disk, integrity,
                    readers):
        metrics.add_collector(collect, collect.__name__)
    metrics.add_collector(lambda: sysindex_samples(app), "sysindex")
