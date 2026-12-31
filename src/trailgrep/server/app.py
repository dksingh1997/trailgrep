"""`App`: the object every route handler and service receives.

    app = App(load_config())            # Store, the search engine, Auth, routes, services
    response = app.handle(request)      # authenticate, CSRF, dispatch, audit, headers

Nothing here opens a socket: `trailgrep.server.httpd` turns socket requests into `Request`
values and calls `handle`. See docs/spec/server.md, section 2, for the attributes.

What `handle` adds around a handler, in order: a request id and a request scope (so
every audit event of the request carries the id and the source), the body limit of the
route, authentication, the rate limit of the caller, the CSRF check, the stored response
of an `Idempotency-Key`, the handler, the audit record, the response headers, and the
request's line in the metrics.
"""

import collections
import hmac
import math
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.api import ApiError, Request, Response, Router, dispatch, error_response
from trailgrep.api.routes import RoutesMissing, load_all
from trailgrep.api.services import SERVICE_MODULES, ServiceEntry, load_services
from trailgrep.auth import Auth, AuthError, CsrfError, Principal
from trailgrep.auth.web import CSRF_HEADER, SAFE_METHODS, csrf_ok, session_token_from_cookie
from trailgrep.core.plugins import load_plugins, plugin_names
from trailgrep.core.timeutil import TimeError, parse_time
from trailgrep.store import USAGE_METRICS, Store, timestamp

from . import config as config_module
from .. import searchguard, searchlimits
from ..cluster import telemetry
from . import admission, context, logs
from .idempotency import HEADER as IDEMPOTENCY_HEADER
from .idempotency import IdempotencyStore, check_key, fingerprint
from .metrics import PATH as METRICS_PATH
from .metrics import Metrics
from .metrics import page as metrics_page
from .ratelimit import EXEMPT_PATHS, RateLimiter, bucket_for, caller_key
from .role import Coordinator, open_path
from .scheduler import Scheduler, drain_usage
from .scoped import Refused, run_scoped

__all__ = ["App", "VERSION"]

VERSION = "0.1.0"
MAX_USAGE_BACKLOG = 10000
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")
_OUR_TOKENS = ("tgk_", "pls_")
_USAGE_ALIASES = {"queries": "queries_run", "scanned": "events_scanned"}
#: POST endpoints that read and change nothing. They are not recorded as writes; a query
#: that runs is recorded by `App.query` instead.
_READ_PREFIXES = ("/v1/query", "/mcp")
_READ_SUFFIXES = ("/validate", "/test", "/preview", "/discover")
ANONYMOUS = "anonymous"
#: Usage metrics that are also counters on the metrics page.
_USAGE_COUNTERS = {
    "bytes_ingested": "trailgrep_ingest_bytes_total",
    "events_ingested": "trailgrep_ingest_events_total",
    "bytes_collected": "trailgrep_collected_bytes_total",
    "events_collected": "trailgrep_collected_events_total",
    "events_scanned": "trailgrep_query_events_scanned_total",
    "bytes_scanned": "trailgrep_query_bytes_scanned_total",
}
#: Engine names of the built-in indexes, as queries and the audit log write them.
_BUILT_IN = {"audit": "_audit", "usage": "_usage", "detections": "_detections"}
#: How long the mean event size of an index is remembered (for `bytes_scanned`).
EVENT_SIZE_SECONDS = 300.0
#: The setting in which `trailgrep.lifecycle.deletions` keeps its list, and how long
#: "none is pending" is believed while the lifecycle service is not loaded.
DELETIONS_SETTING = "lifecycle.deletions"
DELETIONS_CHECK_SECONDS = 5.0

HSTS = "max-age=31536000"
_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")

API_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Cache-Control", "no-store"),
)


class App(object):
    """The API server's application object.

    config: a `trailgrep.server.config.Config`, a plain mapping (defaults fill the rest) or
    None for `load_config()`. engine, store: injected parts; built from the settings when
    left out.

    Keyword-only extras, for tests and embedding: `clock` (epoch seconds), `env` (the
    environment the store and the bootstrap key are read from), `execute` (a stand-in for
    `trailgrep.query.execute`), `service_modules` and `route_modules` (which to load; None
    means all), `auth_overrides` (see `trailgrep.auth.Auth`), `log` (a callable).
    """

    def __init__(self, config: Any = None, engine: Any = None, store: Any = None, *,
                 clock: Optional[Callable[[], float]] = None,
                 env: Optional[Mapping[str, str]] = None,
                 execute: Optional[Callable[..., Any]] = None,
                 service_modules: Optional[Sequence[str]] = None,
                 route_modules: Optional[Sequence[str]] = None,
                 auth_overrides: Optional[Mapping[str, Any]] = None,
                 log: Optional[Callable[[str], None]] = None):
        if config is None:
            config = config_module.load_config(env)
        elif not isinstance(config, config_module.Config):
            config = config_module.from_mapping(config)
        self.config = config
        self.system_search_admission = admission.SystemAdmission(config)
        self._clock = clock or time.time
        self._log = log
        self._log_lock = threading.Lock()
        self._execute = execute
        # The deployment's own modules come first: what they add (a source type, an
        # alert destination, an engine) must be there before any part is built.
        self.plugins = plugin_names(config)
        load_plugins(self.plugins)
        for name in self.plugins:
            self.log("plugin loaded: %s" % name)
        self._owns_store = store is None
        if store is None:
            store = Store(config.db_path, env=env, clock=clock)
        self.store = store
        if engine is None:
            from trailgrep.engine import open_engine
            engine = open_engine(config["engine"], config["engine_url"])
        self.engine = engine
        overrides = dict(auth_overrides or {})
        if config.get("setup_from_anywhere") is True:
            # The first-run rules read this from the auth settings (and from the
            # environment); a value in the settings file reaches them here.
            overrides.setdefault("setup_from_anywhere", True)
        self.auth = Auth(self.store, overrides)
        self.services = {}  # type: Dict[str, Any]
        self.started_at = self.now()
        self._usage_outbox = collections.deque(maxlen=MAX_USAGE_BACKLOG)  # type: Any
        self._usage_lock = threading.Lock()
        self._sso = None  # type: Any
        self.sso_transport = None  # type: Any
        self._started = False
        self.metrics = Metrics()
        self.search_admission = admission.Admission(config)
        self.limiter = RateLimiter(config.rates, clock=self.now)
        self.idempotency = IdempotencyStore(clock=self.now)
        #: How the audit writer is doing; the platform health check reads it.
        self.audit_state = {"written": 0, "failed": 0, "consecutive_failures": 0,
                            "last_error": None, "last_failure_at": None,
                            "last_success_at": None}  # type: Dict[str, Any]
        self._query_seen = threading.local()
        self._event_sizes = {}  # type: Dict[str, Any]
        #: The reads of index statistics that are under way, by index (`_event_size`).
        self._event_reads = {}  # type: Dict[str, Any]
        self._event_lock = threading.Lock()
        #: `query` leaves out the events of pending deletions for every caller, so the
        #: query endpoints must not do it a second time (`trailgrep.lifecycle.guard`).
        self.applies_pending_exclusions = True
        self._deletions_checked = None  # type: Optional[Tuple[float, bool]]
        #: True when the store's own writer counts every audit event (see below).
        self._audit_counted = _stamp_store_audit(self.store, self._count_audit)

        self.auth.bootstrap(env)
        self.router = Router()
        try:
            if route_modules is None:
                self.route_report = load_all(self.router, self.log)
            else:
                self.route_report = _load_routes(self.router, route_modules, self.log)
        except RoutesMissing:
            # A server without its routes does not start. Nothing runs yet; the store
            # this app opened is closed again.
            if self._owns_store:
                self.store.close()
            raise
        modules = SERVICE_MODULES if service_modules is None else tuple(service_modules)
        self.service_entries = load_services(self, modules, self.log)  # type: List[ServiceEntry]
        self.scheduler = Scheduler(self, self.service_entries)
        #: Which process does the background work of this data directory.
        self.coordinator = Coordinator(self, mode=config.get("role") or "auto",
                                       timeout=config.get("lease_timeout") or 30)
        self.scheduler.allowed = self.coordinator.may_run
        self.scheduler.claim_slot = self.coordinator.claim_run
        self._background = False
        from .casenotify import install as watch_cases
        watch_cases(self)
        from .selfmetrics import register_collectors
        register_collectors(self)

    # -- the contract of docs/spec/server.md -----------------------------------------

    @property
    def access(self) -> Any:
        return self.auth.access

    def now(self) -> float:
        return float(self._clock())

    def log(self, message: str, **fields: Any) -> None:
        """Write one log line. Every part of the server logs through here with a plain
        message; the `log_format` setting decides whether the line is text or one JSON
        object (`trailgrep.server.logs`). Credentials are hidden in both. `fields` are the
        extra keys of a JSON line (`level`, `status`, `ms`, ...); the request id, the
        source and the caller come from the request the line is written in. Never
        raises."""
        try:
            now = self.now()
            kind = self.config.get("log_format") or "text"
            line = logs.render(kind, message, now, fields, context.current(),
                               bool(self.config.get("log_queries")))
            if self._log is not None:
                self._log(line)
                return
            if kind != "json":
                line = "%s %s" % (logs.stamp(now), line)
            with self._log_lock:
                sys.stderr.write(line + "\n")
                sys.stderr.flush()
        except Exception:  # noqa: BLE001 - a log line must never break what logged it
            pass

    def service(self, name: str) -> Any:
        try:
            return self.services[name]
        except KeyError:
            raise ApiError.unavailable("The %s service is not running." % name,
                                       "service_unavailable")

    def audit(self, request: Any, action: str, target: Any = None,
              detail: Optional[Dict[str, Any]] = None, outcome: str = "success") -> None:
        """Record an `_audit` event. `request` is a `Request` or a `Principal`.

        A handler that calls this for its own request replaces the automatic record
        `handle` would write, so one request leaves one event.
        """
        self._record_audit(request, action, target, detail, outcome)
        if isinstance(request, Request):
            request.audited = True  # type: ignore[attr-defined]

    def _record_audit(self, request: Any, action: str, target: Any = None,
                      detail: Optional[Dict[str, Any]] = None,
                      outcome: str = "success") -> None:
        is_request = isinstance(request, Request)
        principal = request.principal if is_request else request
        if principal is None and is_request:
            actor = {"id": ANONYMOUS, "type": ANONYMOUS, "ip": request.remote_ip}  # type: Any
        else:
            actor = principal
        if isinstance(target, Mapping):
            resource = dict(target)  # type: Optional[Dict[str, Any]]
        elif target is None:
            resource = None
        else:
            resource = {"id": str(target)}
        shown = dict(detail or {})
        scope = context.current()
        if is_request:
            if not request.request_id:
                request.request_id = scope.request_id if scope is not None \
                    and scope.request is request else context.new_request_id()
            shown.setdefault("request_id", request.request_id)
            shown.setdefault("source", context.source_of(request))
            shown.setdefault("method", request.method)
            shown.setdefault("path", request.path)
        else:
            shown.setdefault("request_id", scope.request_id if scope is not None
                             else context.new_request_id("sys"))
            shown.setdefault("source", scope.source if scope is not None else context.SYSTEM)
        if outcome not in ("success", "failure", "denied"):
            outcome = "failure"
        state = self.audit_state
        try:
            self.store.record_audit(actor, action, resource, outcome, shown or None)
            state["written"] += 1
            state["consecutive_failures"] = 0
            state["last_success_at"] = self.now()
            if not self._audit_counted:
                self._count_audit(outcome)
        except Exception as err:  # noqa: BLE001 - never fail a request over its audit line
            state["failed"] += 1
            state["consecutive_failures"] += 1
            state["last_error"] = "%s: %s" % (type(err).__name__, err)
            state["last_failure_at"] = self.now()
            self.metrics.inc("trailgrep_audit_write_failures_total")
            self.log("audit record %s was lost: %s: %s" % (action, type(err).__name__, err))

    def _count_audit(self, outcome: Any) -> None:
        """One more audit event for `GET /metrics`, whoever wrote it."""
        self.metrics.inc("trailgrep_audit_events_total", {
            "outcome": outcome if outcome in ("success", "failure", "denied") else "failure"})

    def request_scope(self, request: Request) -> Any:
        """The scope `dispatch` opens around a handler (see `trailgrep.server.context`), or
        None when `handle` already opened one for this request. A request that reaches
        `dispatch` without passing `handle` gets its id here."""
        found = context.current()
        if found is not None and found.request is request:
            return None
        if not request.request_id:
            request.request_id = context.new_request_id()
        return context.scope(request.request_id, request=request)

    def record_usage(self, metric: str, amount: float, **dimensions: Any) -> None:
        """Record a `_usage` event and add it to the store's daily counters.

        Dimensions: `index`, `actor`, `source` and anything else worth keeping on the
        event. The `sysindex` service does both when it runs; without it the counters
        are still kept and the event waits to be indexed. Never raises.
        """
        name = _USAGE_ALIASES.get(metric, metric)
        counter = _USAGE_COUNTERS.get(name)
        if counter is not None:
            self.metrics.inc(counter, None, amount)
        record = getattr(self.services.get("sysindex"), "record_usage", None)
        try:
            if callable(record):
                record(name, amount, **dimensions)
                return
            # `when` (or `_time`, `time`) is the moment the usage happened, not a
            # dimension: the demo and a backfill record usage for days that are over.
            # Missing or unreadable, it is now, as in the `sysindex` service.
            given = [dimensions.pop(key, None) for key in ("_time", "time", "when")]
            now = _usage_moment(next((item for item in given if item is not None), None),
                                self.now())
            event = {"_time": timestamp(now), "metric": name, "amount": amount}
            for key, value in dimensions.items():
                if value is not None:
                    event[key] = value.audit_actor() if hasattr(value, "audit_actor") else value
            with self._usage_lock:
                self._usage_outbox.append(event)
            if name in USAGE_METRICS and not isinstance(amount, bool) and int(amount) > 0:
                self.store.add_usage(index=_text(dimensions.get("index")),
                                     actor=_actor_id(dimensions.get("actor")),
                                     source=_text(dimensions.get("source")), when=now,
                                     **{name: int(amount)})
        except Exception as err:  # noqa: BLE001
            self.metrics.inc("trailgrep_usage_events_lost_total")
            self.log("usage record %s was lost: %s: %s" % (name, type(err).__name__, err))

    def drain_usage(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """Take up to `limit` usage events that wait to be indexed (oldest first)."""
        taken = []  # type: List[Dict[str, Any]]
        with self._usage_lock:
            while self._usage_outbox and len(taken) < limit:
                taken.append(self._usage_outbox.popleft())
        return taken

    def requeue_usage(self, events: Sequence[Dict[str, Any]]) -> None:
        """Put events back at the front after a failed delivery."""
        with self._usage_lock:
            self._usage_outbox.extendleft(reversed(list(events)))

    # -- queries -----------------------------------------------------------------------

    def _executor(self) -> Callable[..., Any]:
        """The query executor, behind a pass-through that notes which engine indexes
        each run was allowed to read (for the audit record of the query)."""
        if self._execute is None:
            from trailgrep.query import execute
            self._execute = execute
        run = self._execute
        seen = self._query_seen

        def observed(query: Any, engine: Any, *args: Any, **kwargs: Any) -> Any:
            names = kwargs.get("allowed_indexes")
            box = getattr(seen, "indexes", None)
            if box is not None and names:
                box.update(str(name) for name in names)
            return run(query, engine, *args, **kwargs)
        return observed

    def _deletions_pending(self) -> bool:
        """Whether the store holds a deletion the engine has not applied yet. Asked only
        while the lifecycle service is not loaded, and remembered for a few seconds."""
        now = time.monotonic()
        held = self._deletions_checked
        if held is not None and held[0] > now:
            return held[1]
        value = self.store.get_setting(DELETIONS_SETTING, None)
        items = value.get("items") if isinstance(value, dict) else None
        found = any(isinstance(item, dict) and item.get("state") == "pending"
                    for item in items or [])
        self._deletions_checked = (now + DELETIONS_CHECK_SECONDS, found)
        return found

    def _pending_groups(self, names: List[str]) -> List[Tuple[List[str], List[str]]]:
        """What the scoped query layer asks for every query: the filters of the pending
        deletions of the indexes it reads (`trailgrep.lifecycle.exclusion_groups`). Fails
        closed: when a deletion is pending and its filters cannot be had, the query is
        not run. A server whose lifecycle service did not load still hides what an
        earlier run was asked to delete."""
        try:
            if "lifecycle" not in self.services and not self._deletions_pending():
                return [(list(names), [])]
            from trailgrep import lifecycle
            return lifecycle.exclusion_groups(names, app=self)
        except ApiError:
            raise
        except Exception as err:  # noqa: BLE001 - never show events that are being deleted
            self.log("query: the pending deletions could not be read, so the query was "
                     "not run: %s: %s" % (type(err).__name__, err))
            raise ApiError.unavailable(
                "Events are being deleted from this deployment, and what to leave out of "
                "a search could not be worked out, so the query was not run. Try again in "
                "a moment.", "deletions_unavailable")

    def _event_size(self, index: str, until: Optional[float] = None) -> Optional[float]:
        """Mean bytes of one event of an engine index, from the engine's own statistics,
        remembered for a few minutes. None when the engine does not say.

        The statistics are a call to the engine, which on a slow store can take longer
        than the query that asks, so the caller never makes it: it is made in a thread
        of its own, one at a time for an index. A size that is remembered answers at
        once, also when it is old, and is then read again behind the caller's back. An
        index asked about for the first time is waited for until `until` (on the clock
        of `time.monotonic`; None: not at all) and is None for this caller when the
        read is not done by then. The next caller has it."""
        now = self.now()
        with self._event_lock:
            kept = self._event_sizes.get(index)
            if kept is not None and 0 <= now - kept[0] < EVENT_SIZE_SECONDS:
                return kept[1]
            done = self._event_reads.get(index)
            if done is None:
                done = threading.Event()
                reader = threading.Thread(target=self._read_event_size, args=(index, done),
                                          name="trailgrep-event-size", daemon=True)
                try:
                    reader.start()
                except RuntimeError:  # no thread to be had: no new size this time
                    return kept[1] if kept is not None else None
                # The reader takes this lock before it is done, so it cannot have
                # removed the entry that is made here.
                self._event_reads[index] = done
        if kept is not None:
            return kept[1]
        if until is not None:
            done.wait(max(0.0, until - time.monotonic()))
        with self._event_lock:
            kept = self._event_sizes.get(index)
        return kept[1] if kept is not None else None

    def _read_event_size(self, index: str, done: Any) -> None:
        """Ask the engine for the statistics of an index and remember the mean size of
        its events. A read that fails keeps the size it had: what an event weighs does
        not change because the store did not answer once."""
        size = None  # type: Optional[float]
        failed = False
        try:
            describe = getattr(self.engine, "describe", None)
            if callable(describe):
                found = describe(index)
                events = found.get("num_published_docs", found.get("events"))
                stored = None
                for name in ("size_published_docs_uncompressed", "size_published_splits",
                             "size_bytes"):
                    if isinstance(found.get(name), (int, float)) and found.get(name):
                        stored = found[name]
                        break
                if stored and isinstance(events, (int, float)) and events > 0:
                    size = float(stored) / float(events)
        except Exception:  # noqa: BLE001 - an estimate that is missing is not an error
            failed = True
        finally:
            with self._event_lock:
                kept = self._event_sizes.get(index)
                if failed and kept is not None:
                    size = kept[1]
                self._event_sizes[index] = (self.now(), size)
                self._event_reads.pop(index, None)
            done.set()

    def _bytes_scanned(self, meta: Mapping[str, Any], indexes: Sequence[str],
                       scanned: int, until: Optional[float] = None) -> Any:
        """`(bytes, estimated)` read by a query. The executor's own figure when it gives
        one; otherwise the events it read times the mean event size of the indexes it
        read. `(None, False)` when neither is known, or when the sizes could not be had
        by `until` (see `_event_size`)."""
        given = meta.get("bytes_scanned")
        if isinstance(given, (int, float)) and not isinstance(given, bool) and given >= 0:
            return int(given), False
        if scanned <= 0 or not indexes:
            return None, False
        for name in indexes:
            self._event_size(name)      # every read that is due starts now, side by side
        sizes = [size for size in (self._event_size(name, until) for name in indexes)
                 if size is not None]
        if not sizes:
            return None, False
        return int(round(scanned * (sum(sizes) / len(sizes)))), True

    def _lookups(self) -> Any:
        """Lookup tables by name for the executor, from the `lookups` service."""
        service = self.services.get("lookups")
        if service is None:
            return None
        for name in ("query_tables", "tables"):
            method = getattr(service, name, None)
            if callable(method):
                return method()
        return service if isinstance(service, Mapping) else None

    def _epoch(self, value: Any, name: str, upper: bool = False) -> Optional[int]:
        if value is None or value == "":
            return None
        current = datetime.fromtimestamp(self.now(), timezone.utc)
        try:
            moment = parse_time(value, current).timestamp()
        except (TimeError, ValueError, OverflowError):
            raise ApiError.bad_request(
                "`%s` is not a time. Use RFC 3339 (2026-12-24T10:00:00Z), a relative form "
                "(-15m, -24h, -7d) or now." % name, field=name)
        return int(math.ceil(moment)) if upper else int(math.floor(moment))

    def query(self, request: Any, text: str, start: Any = None, end: Any = None,
              limit: int = 100, max_scan: Optional[int] = None, source: str = "api", *,
              record: bool = True, after: Any = None, access: Any = None) -> Any:
        """Run a query as the caller and return a `trailgrep.query.Result`.

        `request` is a `Request` or a `Principal`. The caller's allowed indexes,
        restriction filter and masked fields are applied (see `trailgrep.server.scoped`);
        the system principal is not scoped. `start` and `end` are epoch seconds, RFC 3339
        text or relative forms. Usage and an audit event are recorded for every run;
        `record=False` is only for the server's own page reads (Home), which are not
        queries a person ran. A refusal is always recorded.

        What is recorded for a run: usage `queries_run`, `events_scanned` and, when it
        is known, `bytes_scanned`; and (not for the system principal) a `query.run`
        audit event with the text, the time range, the indexes read, the rows returned,
        the events and bytes scanned and the duration. `bytes_scanned` is the executor's
        own figure when it gives one, else an estimate (see `_bytes_scanned`). The
        estimate needs the statistics of the indexes that were read; the answer does
        not wait for them past the search deadline, and is recorded without bytes when
        they are not there by then.

        `after` is the `cursor` of an earlier result of the same query, range and
        caller: the events that follow it are returned (`trailgrep.query.Result`). An
        export reads on with it when more events share one second than one query may
        return.

        `access` is for a caller in this process that passes a `Principal` and has read
        that principal's rights itself (`self.access.context(principal)`): the query runs
        under exactly that `Access`, and none is read here. A query job passes it, so
        that it knows which data scope the rows it keeps were read under. A `Request`
        keeps the access it carries, and an `Access` that was read for another principal
        is not used.
        """
        from trailgrep.query import parse
        is_request = isinstance(request, Request)
        principal = request.principal if is_request else request
        if not isinstance(principal, Principal):
            raise ApiError.unauthenticated()
        if is_request and request.access is not None:
            access = request.access
        elif access is None or getattr(access, "principal", None) is not principal:
            access = self.access.context(principal)
        if not getattr(access, "live", True):
            raise ApiError.forbidden("This account is no longer active.")
        if is_request and source == "api":
            source = context.source_of(request)
        system = principal.kind == "system"
        if not isinstance(text, str) or not text.strip():
            raise ApiError.bad_request("Write a query to run.", "invalid_query")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ApiError.bad_request("`limit` must be a whole number, 0 or more.",
                                       field="limit")
        scan_default = int(self.config["query_max_scan"])
        if max_scan is None:
            max_scan = scan_default
        elif isinstance(max_scan, bool) or not isinstance(max_scan, int) or max_scan < 1:
            raise ApiError.bad_request("`max_scan` must be a whole number, 1 or more.",
                                       field="max_scan")
        if not system:
            limit = min(limit, int(self.config["query_max_limit"]))
            max_scan = min(max_scan, int(self.config["query_max_scan_limit"]))
        first = self._epoch(start, "start")
        last = self._epoch(end, "end", upper=True)
        if first is not None and last is not None and first > last:
            raise ApiError.bad_request("`start` is after `end`.", field="start")
        scope = getattr(access, "scope", None)
        if scope is None:  # an access object without a data scope reads nothing
            from trailgrep.auth import DataScope
            scope = DataScope([])
        began = time.monotonic()
        outer = getattr(self._query_seen, "indexes", None)
        read = self._query_seen.indexes = set()  # filled by the executor's pass-through
        outcome = "error"
        try:
            with self.search_admission.slot(text, request):
                parsed = parse(text)
                result = run_scoped(parsed, self.engine, scope, self._executor(), first, last,
                                    limit=limit, max_scan=max_scan, lookups=self._lookups(),
                                    now=self.now(), parse=parse,
                                    exclusions=self._pending_groups, after=after)
            outcome = admission.outcome(result.meta or {})
            if outcome == "integrity" and not self.config["search_allow_partial_results"]:
                raise ApiError.unavailable("Publication could not be verified. Retry the search.",
                                           "incomplete_index")
        except Refused as err:
            outcome = "denied"
            self.audit(request, "access.denied", None,
                       {"reason": err.audit_reason, "query": text, "source": source},
                       "denied")
            raise
        except searchguard.SearchBusy as err:
            outcome = "rejected"
            telemetry.inc("search_rejected_total")
            raise ApiError(429, "search_overloaded", "Reader capacity is busy. Retry later.",
                           retry_after=1) from err
        except searchguard.SearchTimeout as err:
            outcome = "timeout"
            raise ApiError(504, "search_timeout", "Search deadline exceeded.") from err
        except searchguard.SearchCancelled as err:
            outcome = "cancelled"
            raise ApiError(499, "search_cancelled", "Search was cancelled.") from err
        except searchlimits.LimitExceeded as err:
            outcome = "rejected"
            raise ApiError(422, "aggregation_limit", str(err)) from err
        except ApiError as err:
            if err.status == 429:
                outcome = "rejected"
            raise
        finally:
            self._query_seen.indexes = outer
            if record or outcome in ("denied", "error", "timeout", "cancelled", "rejected",
                                     "integrity"):
                telemetry.inc("search_outcomes_total", labels={"outcome": outcome})
                self.metrics.inc("trailgrep_queries_total", {"source": source, "outcome": outcome})
                self.metrics.observe("trailgrep_query_duration_seconds", {"source": source},
                                     time.monotonic() - began)
        seconds = time.monotonic() - began
        meta = result.meta or {}
        if not system and self.config.get("log_queries"):
            # A debug setting: the text of a query is in the log only when it is on.
            self.log("query ran in %d ms, %d events scanned"
                     % (int(round(seconds * 1000.0)), int(meta.get("scanned") or 0)),
                     level="info", query=text, ms=seconds * 1000.0, actor=principal.id,
                     source=source)
        if not record:
            return result
        actor = principal.id
        self.record_usage("queries", 1, actor=actor, source=source)
        scanned = int(meta.get("scanned") or 0)
        if scanned > 0:
            self.record_usage("events_scanned", scanned, actor=actor, source=source)
        # The search is over and its deadline no longer guards anything, so the one call
        # to the engine that is left is bounded by hand: the answer does not wait for
        # index statistics past the moment the search itself would have been given up.
        size, estimated = self._bytes_scanned(
            meta, sorted(read), scanned, began + float(self.config["search_timeout_seconds"]))
        if size:
            self.record_usage("bytes_scanned", size, actor=actor, source=source)
        if not system:
            rows = result.rows if result.rows is not None else result.events
            detail = {
                "query": text, "start": first, "end": last, "source": source,
                "matched": meta.get("matched"), "scanned": meta.get("scanned"),
                "partial": meta.get("partial"),
                "indexes": sorted(_BUILT_IN.get(name, name) for name in read),
                "rows": len(rows) if rows is not None else 0,
                "events_scanned": scanned,
                "duration_ms": int(round(seconds * 1000.0))}  # type: Dict[str, Any]
            if "at_least" in meta:
                # `matched` is None: a `head` stopped the read before it had counted.
                detail["at_least"] = meta["at_least"]
            if size is not None:
                detail["bytes_scanned"] = size
                detail["bytes_scanned_estimated"] = estimated
            self._record_audit(request, "query.run", None, detail)
        return result

    # -- requests ------------------------------------------------------------------------

    def handle(self, request: Request) -> Response:
        """Serve one API request: authenticate, check CSRF, dispatch, audit, add headers.
        Never raises and never returns a traceback."""
        began = time.monotonic()
        request.in_process = False
        request.request_id = _request_id(request.header("x-request-id"))
        with context.scope(request.request_id, request=request):
            try:
                response = self._serve(request)
            except Exception as err:  # noqa: BLE001 - every error becomes a response
                response = error_response(err, self.log)
            try:
                self._finish(request, response)
            except Exception as err:  # noqa: BLE001
                self.log("could not finish response headers: %s: %s"
                         % (type(err).__name__, err))
        self.observe_request(request.method, getattr(request.route, "pattern", None),
                             response.status, time.monotonic() - began)
        return response

    def observe_request(self, method: str, route: Optional[str], status: int,
                        seconds: float) -> None:
        """Count one answered request on the metrics page. `route` is a route pattern;
        a request that matched no route is counted under `unmatched`."""
        labels = {"method": method if method in _METHODS else "other",
                  "route": route or "unmatched"}
        self.metrics.observe("trailgrep_http_request_duration_seconds", labels, seconds)
        self.metrics.inc("trailgrep_http_requests_total", dict(labels, status=str(int(status))))

    def body_limit(self, route: Any) -> int:
        """The largest body a route accepts: what the route declares (`max_body`, as
        the lookup uploads do), else the general `max_body_bytes`."""
        declared = getattr(route, "max_body", None) if route is not None else None
        return int(declared) if declared is not None else int(self.config["max_body_bytes"])

    def _serve(self, request: Request) -> Response:
        route = None
        try:
            route, _ = self.router.match(request.method, request.path)
        except ApiError:
            pass  # dispatch answers 404 or 405 below
        request.route = route
        if self.coordinator.mode == "worker" and not open_path(request.path):
            # A worker process does the background work and answers health checks only.
            return Response.error(ApiError.unavailable(
                "This process runs the background work only (role worker). Send API "
                "requests to a process that serves the API.", "worker_only"))
        limit = self.body_limit(route)
        if len(request.body) > limit:
            return Response.error(ApiError.too_large(limit))
        scraped = self._metrics_door(request, route)
        if scraped is not None:
            return scraped
        needs_auth = route is not None and route.auth
        refused = self._authenticate(request, strict=needs_auth)
        limited = self._rate_limit(request)
        if limited is not None:
            return limited
        if refused is not None and needs_auth:
            return refused

        cookie = getattr(request, "session_token", None)
        if cookie and request.principal is not None and route is not None and route.csrf \
                and request.method not in SAFE_METHODS \
                and not csrf_ok(request.method, cookie, request.header(CSRF_HEADER)):
            self.audit(request, "access.denied", None,
                       {"reason": "missing or wrong CSRF token"}, "denied")
            return Response.error(CsrfError(
                "This request needs the %s header. Reload the page and try again."
                % CSRF_HEADER))

        stored, claim = self._idempotent(request, route)
        if stored is not None:
            return stored
        try:
            response = dispatch(self, self.router, request, self.log)
        except BaseException:
            if claim is not None:
                self.idempotency.abandon(*claim)
            raise
        if claim is not None:
            self.idempotency.finish(claim[0], claim[1], response)
        self._audit_outcome(request, route, response)
        return response

    def _metrics_door(self, request: Request, route: Any) -> Optional[Response]:
        """The metrics page for a monitoring system that sent the metrics token, and
        None for every other request, which then goes the usual way (a sign-in with
        `settings:read`).

        The token opens `GET /metrics` and nothing else: the request gets no principal,
        so no other route can take it for a caller. Without a configured token there is
        no door, and the comparison takes the same time whatever was sent.
        """
        token = self.config.metrics_token
        if not token or route is None or route.method != "GET" \
                or route.pattern != METRICS_PATH:
            return None
        scheme, _, sent = (request.header("authorization") or "").strip().partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(
                sent.strip().encode("utf-8"), token.encode("utf-8")):
            return None
        request.principal = None
        request.access = None
        request.session_token = None  # type: ignore[attr-defined]
        return self._rate_limit(request) or metrics_page(self.metrics)

    def _rate_limit(self, request: Request) -> Optional[Response]:
        """Count the request against its caller's bucket. Returns the 429 response when
        the bucket is empty. A refusal is audited once per caller per window, so a
        client in a loop cannot fill the audit log."""
        if not self.limiter.enabled or request.path in EXEMPT_PATHS:
            return None
        principal = request.principal
        bucket = bucket_for(request.path, principal is not None)
        caller = caller_key(principal, request.remote_ip)
        verdict = self.limiter.check(bucket, caller)
        request.rate = verdict  # type: ignore[attr-defined]
        if verdict.allowed:
            return None
        self.metrics.inc("trailgrep_http_requests_rate_limited_total", {"bucket": bucket})
        if verdict.audit:
            self.audit(request, "rate_limit.exceeded", None, {
                "reason": "more than %d requests per minute" % verdict.limit,
                "bucket": bucket, "caller": caller, "limit": verdict.limit,
                "retry_after": verdict.retry_after}, "denied")
        return Response.error(ApiError.rate_limited(verdict.retry_after, verdict.limit, bucket))

    def _idempotent(self, request: Request, route: Any) -> Any:
        """`(stored response, None)` for a POST whose `Idempotency-Key` was seen before,
        `(None, claim)` for one that now holds its key, `(None, None)` for every other
        request. Read-only POSTs (a query, a preview) ignore the header."""
        if request.method != "POST" or route is None or request.principal is None \
                or request.access is None:
            return None, None
        key = check_key(request.header(IDEMPOTENCY_HEADER))
        if key is None:
            return None, None
        if route.audit is None and (route.pattern.startswith(_READ_PREFIXES)
                                    or route.pattern.endswith(_READ_SUFFIXES)):
            return None, None
        if route.permission and not any(request.access.allowed(name)
                                        for name in route.permission):
            return None, None  # `dispatch` refuses it; a stored response is never a way in
        from trailgrep.queryapi.held import mark_of
        mark = mark_of(request.access)  # the data scope this request reads under
        if mark is None:
            return None, None  # no readable scope: nothing is stored and nothing replayed
        principal = request.principal
        caller = "%s:%s" % (principal.kind, principal.id)
        found = self.idempotency.begin(caller, key, fingerprint(
            request.method, request.path, request.query_all, request.body), mark)
        if found.state == "new":
            return None, (caller, key)
        if found.state == "replay":
            self.metrics.inc("trailgrep_http_idempotent_replays_total")
            return found.response, None
        if found.state == "changed":
            # The stored response was made under another data scope: it may hold events
            # of an index, or a field, that this caller may not read any more.
            return Response.error(ApiError.conflict(
                "The first request with this Idempotency-Key succeeded, but your data "
                "scope has changed since, so its response is not shown again. The "
                "request was not run a second time. Look up what it made, or send it "
                "again with a new key.", "idempotency_access_changed")), None
        if found.state == "busy":
            err = ApiError.conflict(
                "A request with this Idempotency-Key is still running. Try again in a "
                "moment.", "idempotency_in_progress")
            err.retry_after = found.retry_after  # type: ignore[attr-defined]
            return Response.error(err), None
        return Response.error(ApiError.conflict(
            "This Idempotency-Key was already used for a different request (another "
            "path or body). Use a new key for a new request, and the same key only to "
            "repeat the same request.", "idempotency_key_reused")), None

    def _authenticate(self, request: Request, strict: bool) -> Optional[Response]:
        """Set `request.principal`, `access` and `source`. Returns the 401 response when
        credentials were sent and are not valid; a public route ignores it."""
        request.principal = None
        request.access = None
        request.session_token = None  # type: ignore[attr-defined]
        authorization = request.header("authorization")
        cookie = session_token_from_cookie(request.header("cookie"))
        principal = None
        try:
            if authorization:
                scheme, _, value = authorization.strip().partition(" ")
                ours = scheme.lower() == "bearer" and value.strip().startswith(_OUR_TOKENS)
                if not strict and not ours:
                    return None  # a push receiver's own token: not ours to judge
                principal = self.auth.authenticate(authorization=authorization,
                                                   ip=request.remote_ip)
                request.source = "api"
            elif cookie:
                principal = self.auth.authenticate(session_token=cookie, ip=request.remote_ip)
                request.source = "app"
            else:
                return None
        except AuthError as err:
            if strict and not authorization:
                self._record_audit(request, "auth.session", None,
                                   {"reason": "session is not valid or has ended"}, "failure")
            return Response.error(err)
        access = self.access.context(principal)
        if not access.live:
            return Response.error(ApiError.unauthenticated(
                "This account or key is no longer active. Sign in again."))
        request.principal = principal
        request.access = access
        if not authorization:
            request.session_token = cookie  # type: ignore[attr-defined]
        return None

    @staticmethod
    def _error_of(response: Response) -> Dict[str, Any]:
        """The `error` object of an answer that carries one, else an empty one."""
        read = getattr(response, "json_body", None)
        try:
            found = read().get("error") if callable(read) else None
        except Exception:  # noqa: BLE001 - the answer is not a JSON object
            found = None
        return found if isinstance(found, dict) else {}

    def _audit_outcome(self, request: Request, route: Any, response: Response) -> None:
        """Successful writes and refused attempts: a request refused for a missing
        permission (403), and one refused because the index is under legal hold (409
        `legal_hold`). Sign-ins are recorded by `trailgrep.auth`."""
        if getattr(request, "audited", False) or route is None:
            return
        status = response.status
        detail = {"status": status}  # type: Dict[str, Any]
        target = {"id": request.params["id"]} if request.params.get("id") else None
        if status == 403:
            if route.permission:
                detail["permission"] = " or ".join(route.permission)
            detail["reason"] = "the caller's roles do not allow this"
            self._record_audit(request, "access.denied", target, detail, "denied")
            return
        if status == 409:
            refused = self._error_of(response)
            if refused.get("code") == "legal_hold":
                # Refused because the index is under legal hold. Who tried to remove
                # held data, and when, belongs to the record as much as a request that
                # was refused for a missing permission.
                detail["code"] = "legal_hold"
                detail["request"] = "%s %s" % (route.method, route.pattern)
                detail["reason"] = "the index is under legal hold"
                if refused.get("index"):
                    detail["index"] = refused["index"]
                    target = target or {"id": refused["index"]}
                self._record_audit(request, "access.denied", target, detail, "denied")
                return
        if request.method in SAFE_METHODS or status >= 400:
            return
        if route.audit is None:
            pattern = route.pattern
            if not route.auth or pattern.startswith(_READ_PREFIXES) \
                    or pattern.endswith(_READ_SUFFIXES):
                return
        action = route.audit or "%s %s" % (route.method, route.pattern)
        self._record_audit(request, action, target, detail, "success")

    def _finish(self, request: Request, response: Response) -> None:
        present = {name.lower() for name, _ in response.headers}
        if request.request_id and "x-request-id" not in present:
            response.headers.append(("X-Request-Id", request.request_id))
        for name, value in API_HEADERS:
            if name.lower() not in present:
                response.headers.append((name, value))
        if self.config.secure and "strict-transport-security" not in present:
            response.headers.append(("Strict-Transport-Security", HSTS))
        verdict = getattr(request, "rate", None)
        if verdict is not None:
            for name, value in verdict.headers():
                if name.lower() not in present:
                    response.headers.append((name, value))
        if response.status == 401 and "www-authenticate" not in present:
            response.headers.append(("WWW-Authenticate", 'Bearer realm="trailgrep"'))

    # -- single sign-on --------------------------------------------------------------

    @property
    def sso(self) -> Any:
        """The `SingleSignOn` helper, built on first use."""
        if self._sso is None:
            from trailgrep.auth.sso import SingleSignOn
            transport = self.sso_transport
            if transport is None:
                from trailgrep.collect.transport import urllib_transport
                transport = urllib_transport
            self._sso = SingleSignOn(self.auth, transport)
        return self._sso

    # -- lifecycle -------------------------------------------------------------------

    @property
    def first_run(self) -> bool:
        """True while no person can sign in: the first administrator still has to be
        created. Service accounts and accounts without a password do not count."""
        return self.auth.setup_required()

    def start(self) -> None:
        """Start this process. The one that holds the worker lease of the data directory
        starts every service and the scheduler; any other serves requests and waits for
        the lease (`trailgrep.server.role`). With one process, that is this one."""
        if self._started:
            return
        self._started = True
        self.coordinator.start()

    def start_background(self) -> None:
        """Start every service, then the scheduler (unless the settings turn it off).
        The coordinator calls this when the process takes the worker lease."""
        if self._background:
            return
        self._background = True
        for entry in self.service_entries:
            self._call(entry, "start")
        if self.config["scheduler"]:
            self.scheduler.start()

    def keep_background(self) -> None:
        """Ask again for what `start_background` could not get: a scheduler whose
        thread the system refused is started once it gives one, and so is the platform
        watchdog of the health service. The coordinator calls this at every renewal of
        the worker lease. Never raises."""
        if self._background and self.config["scheduler"]:
            self.scheduler.retry()
        if self._background:
            keep = getattr(self.services.get("health"), "keep", None)
            if callable(keep):
                keep()
            # A service asks again for a thread of its own in the same way.
            for entry in self.service_entries:
                self._call(entry, "keep_running")

    def stop_background(self) -> None:
        """Stop the scheduler and what `start_background` started, last started first.
        A service that only has `stop` closes what requests opened; it stays as it is
        until the process stops."""
        if not self._background:
            return
        self._background = False
        self.scheduler.stop()
        for entry in reversed(self.service_entries):
            if callable(getattr(entry.service, "start", None)):
                self._call(entry, "stop")

    def flush_local(self) -> bool:
        """What a process without the worker lease still writes: the `_usage` events of
        the requests it served itself. The coordinator calls this every few seconds in
        such a process. True when nothing is left waiting. Never raises."""
        service = self.services.get("sysindex")
        flush = getattr(service, "flush", None)
        if not callable(flush):
            return False
        try:
            drain_usage(self)
            return bool(flush())
        except Exception as err:  # noqa: BLE001 - the events stay buffered
            self.log("usage events of this process were not written: %s: %s"
                     % (type(err).__name__, err))
            return False

    def stop(self) -> None:
        """Give the worker lease up, stop the scheduler and the services."""
        if not self._started:
            return
        self._started = False
        held = self._background
        self.coordinator.stop()
        self.stop_background()
        if not held:
            self.flush_local()
            # This process has no later pass: what the engine did not take waits in
            # the store for the process that holds the lease.
            keep = getattr(self.services.get("sysindex"), "keep", None)
            if callable(keep):
                keep()
        for entry in reversed(self.service_entries):
            if not callable(getattr(entry.service, "start", None)):
                self._call(entry, "stop")
        self._keep_usage()

    def _keep_usage(self) -> None:
        """Write the usage events that still wait in memory to the store, where the
        `sysindex` service of the server that runs next finds them. They wait there
        only in a process that has no such service to take them. Never raises."""
        events = self.drain_usage(MAX_USAGE_BACKLOG)
        if not events:
            return
        kept = 0
        try:
            from trailgrep.sysindex.service import keep_usage
            kept = keep_usage(self.store, events, self.now())
        except Exception as err:  # noqa: BLE001 - a stop goes on
            self.log("usage events that waited in memory were not kept: %s: %s"
                     % (type(err).__name__, err))
        lost = len(events) - kept
        if lost > 0:
            self.metrics.inc("trailgrep_usage_events_lost_total", None, lost)
            self.log("%d usage events that waited in memory were lost when the server "
                     "stopped" % lost)

    def close(self) -> None:
        self.stop()
        if self._owns_store:
            self.store.close()

    def _call(self, entry: ServiceEntry, name: str) -> None:
        method = getattr(entry.service, name, None)
        if not callable(method):
            return
        try:
            method()
        except Exception as err:  # noqa: BLE001 - one service must not stop the others
            self.log("service %s failed to %s: %s: %s" % (entry.name, name,
                                                          type(err).__name__, err))


def _text(value: Any) -> Optional[str]:
    return None if value is None else str(value)[:255]


def _usage_moment(value: Any, now: float) -> float:
    """Epoch seconds of the moment a usage record names (a number, RFC 3339 text or a
    datetime), or `now` when it names none or one that cannot be read."""
    if value is None or isinstance(value, bool):
        return now
    try:
        if isinstance(value, (int, float)):
            moment = float(value)
        elif isinstance(value, datetime):
            aware = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
            moment = aware.timestamp()
        else:
            moment = parse_time(value, datetime.fromtimestamp(now, timezone.utc)).timestamp()
    except (TimeError, ValueError, TypeError, OverflowError):
        return now
    return moment if math.isfinite(moment) else now


def _actor_id(value: Any) -> Optional[str]:
    """The id of an actor given as a principal, a mapping or an id."""
    if value is None:
        return None
    if hasattr(value, "audit_actor"):
        value = value.audit_actor()
    if isinstance(value, Mapping):
        value = value.get("id")
    return _text(value)


def _stamp_store_audit(store: Any, counted: Optional[Callable[[Any], None]] = None) -> bool:
    """Make the store's own audit events (one for every record change, written in the
    transaction of the change) carry the request id and the source of the request they
    were made for, as the events `App.audit` writes do.

    The store builds those events itself and has no hook for extra fields, so its
    `_audit_event` is wrapped on this store object: the wrapper adds the two fields to
    the event's detail (and, inside a request, its method and path) and calls the
    original. A store that has no such method, or was wrapped already, is left alone.

    One request, one event of a kind. A route is registered with the action its write is
    recorded under (`audit="sink.create"`), and whoever serves the request (`App.handle`,
    an in-process transport) writes that event after the handler unless the request is
    marked `audited`. Most handlers change a record through the store, which writes the
    same action itself, in the transaction of the change and with the record in it.
    When the wrapper sees the route's own action written for the request it marks the
    request, so the second event is not written. An event with another action (a rule
    switched on is `rule.update` in the store and `rule.enable` on the route) is a
    second fact and is kept.

    counted: called with the outcome of every event the wrapper wrote, so the metrics
    count the events services write straight to the store as well as those of
    `App.audit`. Returns True when the wrapper is in place and calls it.
    """
    original = getattr(store, "_audit_event", None)
    if not callable(original) or getattr(original, "stamps_context", False):
        return False

    def audit_event(conn: Any, who: Any, action: Any, resource: Any, outcome: Any,
                    detail: Any = None, *args: Any, **kwargs: Any) -> Any:
        request = None
        try:
            shown = dict(detail) if isinstance(detail, Mapping) else {}
            scope = context.current()
            shown.setdefault("request_id", scope.request_id if scope is not None
                             else context.new_request_id("sys"))
            shown.setdefault("source", scope.source if scope is not None else context.SYSTEM)
            request = scope.request if scope is not None else None
            if isinstance(request, Request):
                shown.setdefault("method", request.method)
                shown.setdefault("path", request.path)
        except Exception:  # noqa: BLE001 - the event matters more than its labels
            shown = detail
        written = original(conn, who, action, resource, outcome, shown, *args, **kwargs)
        _mark_route_audited(request, action, outcome)
        if counted is not None:
            try:
                counted(outcome)
            except Exception:  # noqa: BLE001 - a counter never costs an audit event
                pass
        return written

    audit_event.stamps_context = True  # type: ignore[attr-defined]
    try:
        store._audit_event = audit_event  # noqa: SLF001 - see the docstring
    except Exception:  # noqa: BLE001 - a store that takes no attributes keeps its events
        return False
    return counted is not None


def _mark_route_audited(request: Any, action: Any, outcome: Any) -> None:
    """The event a route is named for has been written for this request: mark it, so
    that whoever serves the request does not write the same action a second time."""
    try:
        route = getattr(request, "route", None)
        if route is not None and outcome == "success" \
                and getattr(route, "audit", None) == action:
            request.audited = True
    except Exception:  # noqa: BLE001 - at worst the request leaves two events, as before
        pass


def _request_id(sent: Optional[str]) -> str:
    """The caller's request id when it is safe to echo, else a new one."""
    if sent and _REQUEST_ID.match(sent.strip()):
        return sent.strip()
    return "req_" + secrets.token_hex(8)


def _load_routes(router: Router, modules: Sequence[str],
                 log: Optional[Callable[[str], None]] = None) -> Dict[str, str]:
    """Register the named route modules only (`core`, `auth`, ...). For tests."""
    import importlib
    report = {}  # type: Dict[str, str]
    for name in modules:
        try:
            module = importlib.import_module("trailgrep.api.routes." + name)
            module.register(router)
            report[name] = "ok"
        except Exception as err:  # noqa: BLE001
            report[name] = "%s: %s" % (type(err).__name__, err)
            if log is not None:
                log("route module %s was skipped: %s: %s" % (name, type(err).__name__, err))
    return report
