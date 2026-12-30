"""The delivery engine: routing, digests, rate limits, retries, circuit breaker, log.

    result = deliver(detection, sink, transport=None, sleep=None, now=None)

`deliver` never raises for a delivery problem; read `result.status`:

    delivered     the destination accepted the message
    failed        it did not, after any retries (`result.error`, `result.reason`)
    skipped       routing, a disabled sink or an unsupported action (`result.reason`)
    queued        held for a digest; `flush_due` sends it
    rate_limited  over the sink's per-minute limit; a summary follows
    circuit_open  the sink failed repeatedly and is resting
    duplicate     this alert was already delivered to this sink

Every attempt, and every decision not to send, produces one log record. Records and
results never contain a secret.

A caller that stops gives `halt`, which says when its time is over. From then on no
further attempt is made and no new message is begun: a delivery that was waiting for
its next attempt ends as `failed` with the reason `shutdown` and the attempts it made,
and the caller decides what that means (it may have written the alert down, to be sent
by whoever delivers next).

A caller whose thread must go on whatever happens (a worker's) gives `guard`. What a
transport, a template or a sink type raises that is no `Exception` (a `SystemExit` from
a plugin) is then a failed delivery like any other error of theirs, and is not raised.
Without `guard` it is raised, as an interrupt of the caller is; a digest or a summary
that was on its way then is kept as it was and goes out with the next flush.
"""

import hashlib
import random
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from .base import SinkType, get_sink_type, matches_any
from .errors import (PermanentTransportError, SinkConfigError, SinkError, TransportError,
                     UrlNotAllowed)
from .model import (Outcome, Request, Response, as_dict, normal_detection, normal_severity,
                    sample_detection, severity_rank, SEVERITIES)
from .redact import Redactor
from .render import alert_url, highest_severity, render_alert
from .tmpl_filters import parse_time
from .types_webhook import event_name
from .urlcheck import check_url, resolve_checked

IDEMPOTENCY_TTL = 24 * 3600.0
RATE_WINDOW = 60.0
MAX_HELD = 200          # alerts remembered for a rate-limit summary (the count is exact)
#: What `DeliveryState.keep` answers for an alert that the sink holds already.
AGAIN = "again"
NOT_SINK_FAULT = (400, 413, 422)  # the payload was refused; the sink itself is healthy
#: What a delivery says that ended because its caller stopped (`halt`).
STOPPED = "stopped before the next attempt"
NOT_BEGUN = "stopped before it was sent"


@dataclass
class DeliveryResult(object):
    status: str
    sink_id: str = ""
    sink_name: str = ""
    sink_type: str = ""
    detection_id: str = ""
    action: str = "trigger"
    reason: Optional[str] = None
    error: Optional[str] = None
    http_status: Optional[int] = None
    attempts: List[Dict[str, Any]] = field(default_factory=list)
    idempotency_key: Optional[str] = None
    retry_after: Optional[float] = None
    template_errors: List[str] = field(default_factory=list)
    flushed: List["DeliveryResult"] = field(default_factory=list)
    #: For a digest or a rate-limit summary whose alerts a journal kept
    #: (`DeliveryState.journal`): the journal's name for them. Whoever records this
    #: result settles the batch there, with the record. Not part of `to_dict`.
    batch: Optional[str] = None
    #: For a digest or a rate-limit summary: which of the two it is (`digest` or
    #: `summary`), and the alerts it stood for, as they were held. Not part of `to_dict`.
    kind: Optional[str] = None
    alerts: Optional[List[Dict[str, Any]]] = None
    #: A digest or summary that was on its way when its holder gave it up
    #: (`DeliveryState.give_up`): its alerts were accounted for then, so whoever
    #: records this result records it only when it was delivered after all.
    lost: bool = False
    #: For an alert that filled a digest (`digest_max`): the result of that digest,
    #: which went out with this alert in it. It is the last of `flushed` as well.
    #: Whoever records the results records the alert's own first, then this one: what
    #: became of the digest is said after the alert was said to be held for it.
    filled: Optional["DeliveryResult"] = None

    @property
    def ok(self) -> bool:
        """True only when the destination accepted the message."""
        return self.status == "delivered"

    def to_dict(self) -> Dict[str, Any]:
        out = {key: getattr(self, key) for key in (
            "status", "sink_id", "sink_name", "sink_type", "detection_id", "action", "reason",
            "error", "http_status", "attempts", "idempotency_key", "retry_after",
            "template_errors")}
        out["flushed"] = [item.to_dict() for item in self.flushed]
        return out


class DeliveryState(object):
    """What the engine remembers between calls, per sink: breaker, rate window, open
    digest, and the keys of alerts already delivered. In memory and per process.

    journal: where the alerts that are held (for a digest, and for a rate-limit summary)
    are written as well, or None. With one, an alert is written there before it is held
    here, and a digest or summary that goes out carries the journal's name for its
    alerts (`DeliveryResult.batch`), so that a process that is killed loses none of
    them: `trailgrep.detect.held.Journal` is one, and `trailgrep.detect.Deliverer`
    takes up what it holds. Without one, memory is all there is.

    owner: who holds the journal's rows that are in this memory (the journal's
    `claimant()`). Several processes can deliver from one journal for a while, at a
    hand-over; each sends what the journal says is its own, so what is here is what
    this state believes it holds and the journal is asked before anything goes out.
    """

    def __init__(self, journal: Any = None, owner: Any = None) -> None:
        self.lock = threading.RLock()
        self.breakers = {}   # type: Dict[str, Dict[str, Any]]
        self.rates = {}      # type: Dict[str, Dict[str, Any]]
        self.digests = {}    # type: Dict[str, Dict[str, Any]]
        self.delivered = {}  # type: Dict[str, float]
        self.journal = journal
        make = getattr(journal, "claimant", None)
        self.owner = owner if owner is not None or not callable(make) else make()
        #: Per sink, what was being sent when the process that held it was killed, to
        #: be sent again as it was: a list of `(kind, batch, alerts, how many)`.
        self.interrupted = {}  # type: Dict[str, List[Tuple[Any, ...]]]
        #: Per sink, the digests and summaries that are on their way at this moment:
        #: each a dict with `kind`, `batch`, `alerts`, `total` and `lost`. Their alerts
        #: are in no other list while they are here.
        self.sending = {}  # type: Dict[str, List[Dict[str, Any]]]

    def keep(self, kind: str, sink_id: str, opened_at: float, body: Dict[str, Any]) -> Any:
        """Have the journal write an alert that is about to be held. True when it is
        written, and when there is no journal. `AGAIN` when the journal holds this
        alert for the sink already: it is held, and not a second time. False when the
        journal could not write it: the alert would be in memory only, and the caller
        decides what that means."""
        journal = self.journal
        if journal is None:
            return True
        try:
            once = getattr(journal, "hold_once", None)
            if callable(once):
                # An alert the sink holds already is not held a second time: a process
                # that was killed between the hold and its record left it there.
                return True if once(kind, sink_id, opened_at, body,
                                    owner=self.owner)[1] else AGAIN
            journal.hold(kind, sink_id, opened_at, body, owner=self.owner)
            return True
        except Exception:  # a full disk, a busy database, a value that is no JSON
            return False

    def holds(self, kind: str, sink_id: str, body: Dict[str, Any]) -> bool:
        """Whether the journal holds this alert for the sink already. False without a
        journal, and when it cannot be asked: the alert then goes its normal way."""
        ask = getattr(self.journal, "holds", None)
        if not callable(ask):
            return False
        try:
            return bool(ask(kind, sink_id, body))
        except Exception:  # a busy database
            return False

    def closing(self, kind: str, sink_id: str, most: Optional[int] = None) -> Any:
        """The held alerts of a sink are taken to be sent. None without a journal:
        memory is all there is. False when the journal cannot be asked now: nothing is
        sent, and the next flush asks again. Else what the journal says this state
        holds for the sink, which is what goes out: `(batch, alerts, how many)`, the
        journal's name for them, at most `most` of them oldest first, and their number.
        `(None, [], 0)` says that another process has taken them over."""
        journal = self.journal
        if journal is None:
            return None
        try:
            return journal.take(kind, sink_id, self.owner, most)
        except Exception:  # a busy database: they stay written, and held
            return False

    def resuming(self, batch: str, most: Optional[int] = None) -> Any:
        """A batch that was being sent is sent again: `(alerts, how many)` as the
        journal has them for this state, `([], 0)` when it is no longer its own (or its
        outcome is recorded), False when the journal cannot be asked now."""
        journal = self.journal
        if journal is None:
            return False
        try:
            return journal.batch(batch, self.owner, most)
        except Exception:  # asked again at the next flush
            return False

    def give_up(self) -> List[Tuple[str, Dict[str, Any]]]:
        """The holder stops and cannot wait for what is on its way: every digest and
        summary that is being sent at this moment, as `(sink id, what is sent)`. Each is
        marked `lost`, and so is its result when it comes: the caller accounts for its
        alerts now, and the result is recorded only when it was delivered after all."""
        with self.lock:
            found = [(sink_id, flying) for sink_id, waiting in self.sending.items()
                     for flying in waiting if not flying["lost"]]
            for _sink_id, flying in found:
                flying["lost"] = True
        return found

    def breaker_status(self, sink_id: str) -> str:
        """closed | open | half_open, for the status page."""
        breaker = self.breakers.get(sink_id)
        if not breaker or breaker.get("opened_at") is None:
            return "closed"
        return "half_open" if breaker.get("half_open") else "open"

    def reset(self, sink_id: Optional[str] = None) -> None:
        """Forget everything, or what is known of one sink (it was deleted).

        What one sink holds, alerts for its digest or its summary, is not forgotten
        here: nothing would say what became of them, and they would be "queued" for
        ever. Whoever sends from this state settles them. `Deliverer._orphans` records
        every alert that waited for the digest or for the summary of a sink that is
        gone as a failed delivery (`unknown_sink`) and takes it out of the journal, in
        this process or in the one that holds it."""
        with self.lock:
            if sink_id is not None:
                self.breakers.pop(sink_id, None)
                rate = self.rates.get(sink_id)
                if rate is not None and not rate.get("held_count"):
                    del self.rates[sink_id]
                return
            for table in (self.breakers, self.rates, self.digests, self.interrupted,
                          self.sending):
                table.clear()
            self.delivered.clear()
            if self.journal is not None:
                try:
                    self.journal.forget(None)
                except Exception:  # what is left is seen at the next start
                    pass


DEFAULT_STATE = DeliveryState()
_DEFAULT_TRANSPORT = None  # type: Any


def _default_transport() -> Any:
    global _DEFAULT_TRANSPORT
    if _DEFAULT_TRANSPORT is None:
        from .transport import DefaultTransport
        _DEFAULT_TRANSPORT = DefaultTransport()
    return _DEFAULT_TRANSPORT


def _epoch(value: Any) -> float:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.timestamp()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return parse_time(value).timestamp()


def _iso(seconds: float) -> str:
    moment = datetime.fromtimestamp(seconds, timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (moment.microsecond // 1000)


class _Clock(object):
    """`now` may be a callable, a fixed time (number, datetime or RFC 3339 text) or None.
    With a fixed time, sleeping moves the clock forward, so a test needs no real waits."""

    def __init__(self, now: Any, sleep: Optional[Callable[[float], Any]]):
        self._offset = 0.0
        self._fixed = None  # type: Optional[float]
        self._callable = now if callable(now) else None
        if now is not None and not callable(now):
            self._fixed = _epoch(now)
        self._sleep = sleep if sleep is not None else (time.sleep if self._fixed is None
                                                       else (lambda seconds: None))

    def now(self) -> float:
        if self._callable is not None:
            return _epoch(self._callable())
        if self._fixed is not None:
            return self._fixed + self._offset
        return time.time()

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            self._sleep(seconds)
            self._offset += seconds


def _number(value: Any, default: float, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return max(low, min(high, float(value)))


def _strings(value: Any) -> List[str]:
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if str(item).strip()]
    return []


class SinkView(object):
    """A sink with every option read, defaulted and clamped to a sane range."""

    def __init__(self, sink: Any):
        raw = as_dict(sink)
        self.raw = raw
        self.type = str(raw.get("type") or "").strip().lower()
        self.name = str(raw.get("name") or raw.get("id") or self.type)
        self.id = str(raw.get("id") or raw.get("name") or self.type)
        self.config = raw.get("config") if isinstance(raw.get("config"), dict) else {}
        self.enabled = raw.get("enabled", True) is not False
        self.allow_private = raw.get("allow_private") is True
        self.allow_http = raw.get("allow_http") is True
        self.min_severity = raw.get("min_severity")
        self.include_tags = _strings(raw.get("include_tags"))
        self.exclude_tags = _strings(raw.get("exclude_tags"))
        self.rule_ids = _strings(raw.get("rule_ids"))
        self.exclude_rule_ids = _strings(raw.get("exclude_rule_ids"))
        self.digest_seconds = _number(raw.get("digest_seconds"), 0, 0, 24 * 3600)
        self.digest_max = int(_number(raw.get("digest_max"), 100, 2, 500))
        self.digest_bypass_severity = raw.get("digest_bypass_severity")
        self.rate_limit_per_minute = int(_number(raw.get("rate_limit_per_minute"), 0, 0, 100000))
        self.max_retries = int(_number(raw.get("max_retries"), 3, 0, 10))
        self.timeout = _number(raw.get("timeout_seconds"), 10, 1, 120)
        self.backoff_base = _number(raw.get("backoff_seconds"), 1.0, 0.0, 60)
        self.backoff_max = _number(raw.get("backoff_max_seconds"), 30.0, 0.0, 600)
        self.max_retry_after = _number(raw.get("max_retry_after_seconds"), 120, 0, 3600)
        self.breaker_threshold = int(_number(raw.get("breaker_threshold"), 5, 1, 1000))
        self.breaker_cooldown = _number(raw.get("breaker_cooldown_seconds"), 60, 1, 24 * 3600)
        self.send_resolved = raw.get("send_resolved", True) is not False
        self.app_url = raw.get("app_url") if isinstance(raw.get("app_url"), str) else None

    def public(self) -> Dict[str, str]:
        return {"sink_id": self.id, "sink_name": self.name, "sink_type": self.type}


SINK_OPTIONS = ("id", "name", "type", "config", "enabled", "allow_private", "allow_http",
                "min_severity", "include_tags", "exclude_tags", "rule_ids", "exclude_rule_ids",
                "digest_seconds", "digest_max", "digest_bypass_severity",
                "rate_limit_per_minute", "max_retries", "timeout_seconds", "backoff_seconds",
                "backoff_max_seconds", "max_retry_after_seconds", "breaker_threshold",
                "breaker_cooldown_seconds", "send_resolved", "app_url", "description",
                "created_at", "updated_at")


def validate_sink(sink: Any) -> Dict[str, Any]:
    """Check a whole sink (type, config and options). Returns the config with defaults
    filled in. Raises SinkConfigError naming the field; the message holds no value."""
    try:
        raw = as_dict(sink)
    except TypeError:
        raise SinkConfigError("a sink must be an object with a type and a config", "sink")
    for key in raw:
        if key not in SINK_OPTIONS:
            raise SinkConfigError("unknown sink option %r" % key, str(key))
    view = SinkView(raw)
    sink_type = get_sink_type(view.type)
    for key in ("min_severity", "digest_bypass_severity"):
        if raw.get(key) is not None and raw[key] not in SEVERITIES:
            raise SinkConfigError("%s must be one of: %s" % (key, ", ".join(SEVERITIES)), key)
    for key in ("include_tags", "exclude_tags", "rule_ids", "exclude_rule_ids"):
        value = raw.get(key)
        if value is not None and not (isinstance(value, list)
                                      and all(isinstance(item, str) for item in value)):
            raise SinkConfigError("%s must be a list of text values" % key, key)
    for key in ("digest_seconds", "rate_limit_per_minute", "max_retries", "timeout_seconds",
                "digest_max", "breaker_threshold"):
        value = raw.get(key)
        if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))
                                  or value < 0):
            raise SinkConfigError("%s must be a number that is not negative" % key, key)
    for key in ("enabled", "allow_private", "allow_http", "send_resolved"):
        if raw.get(key) is not None and not isinstance(raw[key], bool):
            raise SinkConfigError("%s must be true or false" % key, key)
    if view.app_url:
        check_url(view.app_url, allow_private=True, allow_http=True, what="app_url")
    return sink_type.validate(view.config, view.allow_private, view.allow_http)


def routing_reason(detection: Dict[str, Any], sink: SinkView) -> Optional[str]:
    """Why this sink does not want this detection, or None when it does."""
    if sink.min_severity and severity_rank(detection.get("severity")) < \
            severity_rank(sink.min_severity):
        return "below_min_severity"
    tags = [str(tag) for tag in detection.get("tags") or []]
    if sink.include_tags and not any(matches_any(tag, sink.include_tags) for tag in tags):
        return "no_included_tag"
    if any(matches_any(tag, sink.exclude_tags) for tag in tags):
        return "excluded_tag"
    rule_id = str(detection.get("rule_id") or "")
    if sink.rule_ids and not matches_any(rule_id, sink.rule_ids):
        return "rule_not_included"
    if matches_any(rule_id, sink.exclude_rule_ids):
        return "rule_excluded"
    return None


def idempotency_key(sink_id: str, detection: Dict[str, Any], action: str) -> str:
    identity = detection.get("detection_id")
    if not identity:
        from .model import compact_json
        identity = hashlib.sha256(compact_json(detection)).hexdigest()
    text = "%s|%s|%s" % (sink_id, identity, action)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def parse_retry_after(value: Optional[str], now: float) -> Optional[float]:
    """Seconds to wait, from a `Retry-After` header holding seconds or an HTTP date."""
    if not value:
        return None
    text = str(value).strip()
    try:
        return max(0.0, float(text))
    except ValueError:
        pass
    try:
        moment = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return max(0.0, moment.timestamp() - now)


def _emit(log: Any, record: Dict[str, Any]) -> None:
    if log is None:
        return
    try:
        if callable(log):
            log(record)
        else:
            log.append(record)
    except Exception:  # a broken log must not lose the alert
        pass


class _Run(object):
    """Everything one `deliver` call needs, gathered once."""

    def __init__(self, sink: Any, transport: Any, sleep: Any, now: Any, state: Any, log: Any,
                 rng: Any, resolver: Any, rule: Any, base_url: Optional[str],
                 halt: Optional[Callable[[], Any]] = None, guard: bool = False):
        self.halt = halt
        self.guard = bool(guard)
        self.sink = sink if isinstance(sink, SinkView) else SinkView(sink)
        self.transport = transport
        self.clock = _Clock(now, sleep)
        self.state = state if state is not None else DEFAULT_STATE
        self.log = log
        self.rng = rng if rng is not None else random.random
        self.resolver = resolver
        self.rule = rule
        self.base_url = base_url or self.sink.app_url
        self.sink_type = None  # type: Optional[SinkType]
        self.config = {}  # type: Dict[str, Any]

    def halted(self) -> bool:
        """Whether the caller's time is over: no further attempt, no new message."""
        if not callable(self.halt):
            return False
        try:
            return bool(self.halt())
        except Exception:  # a broken answer stops nothing
            return False

    def held(self, err: BaseException) -> bool:
        """Whether what was raised is dealt with here, as a failed delivery: every
        `Exception`, and with `guard` anything else as well. What is not, is raised."""
        return isinstance(err, Exception) or self.guard

    def result(self, status: str, detection: Dict[str, Any], action: str, **extra: Any) \
            -> DeliveryResult:
        return DeliveryResult(status=status, detection_id=str(detection.get("detection_id") or ""),
                              action=action, **dict(self.sink.public(), **extra))

    def note(self, status: str, detection: Dict[str, Any], action: str, reason: str,
             error: Optional[str] = None, **extra: Any) -> DeliveryResult:
        """A result for a message that was not attempted, with its log record."""
        record = dict(self.sink.public(), time=_iso(self.clock.now()), attempt=0, status=status,
                      reason=reason, action=action,
                      detection_id=str(detection.get("detection_id") or ""),
                      rule_id=str(detection.get("rule_id") or ""))
        if error:
            record["error"] = error
        _emit(self.log, record)
        return self.result(status, detection, action, reason=reason, error=error,
                           attempts=[record], **extra)


def _breaker_blocks(run: _Run) -> bool:
    """True while the sink's circuit is open. After the cool-down one trial is let through."""
    with run.state.lock:
        breaker = run.state.breakers.get(run.sink.id)
        if not breaker or breaker.get("opened_at") is None:
            return False
        if run.clock.now() - breaker["opened_at"] >= run.sink.breaker_cooldown:
            breaker["half_open"] = True
            return False
        return True


def _breaker_record(run: _Run, ok: bool, counts: bool) -> None:
    with run.state.lock:
        breaker = run.state.breakers.setdefault(
            run.sink.id, {"failures": 0, "opened_at": None, "half_open": False})
        if ok:
            breaker.update(failures=0, opened_at=None, half_open=False)
        elif counts:
            breaker["failures"] += 1
            if breaker["half_open"] or breaker["failures"] >= run.sink.breaker_threshold:
                breaker.update(opened_at=run.clock.now(), half_open=False)


def _is_half_open(run: _Run) -> bool:
    breaker = run.state.breakers.get(run.sink.id)
    return bool(breaker and breaker.get("half_open"))


def _send(run: _Run, detection: Dict[str, Any], action: str, key: str,
          max_retries: Optional[int] = None) -> DeliveryResult:
    """Render, build and send one message, with retries. Updates the breaker."""
    sink, sink_type, config = run.sink, run.sink_type, run.config
    assert sink_type is not None
    redactor = Redactor(sink_type.secrets(config))
    try:
        template = config.get(sink_type.payload_field) if sink_type.payload_field else None
        rendered = render_alert(detection, sink.type, rule=run.rule, sink=sink.raw,
                                action=action, base_url=run.base_url,
                                default_title=sink_type.default_title,
                                default_body=sink_type.default_body, payload_template=template)
        request = sink_type.build_request(detection, config, rendered)
        request.timeout = sink.timeout
        request.meta["allow_private"] = sink.allow_private
        if sink_type.idempotency_header:
            request.headers[sink_type.idempotency_header] = key
        if request.kind == "http":
            _scheme, host, port = check_url(request.url, sink.allow_private, sink.allow_http)
            if run.resolver is not None:
                resolve_checked(host, port, sink.allow_private, run.resolver)
    except UrlNotAllowed as err:
        return run.note("failed", detection, action, "url_not_allowed", redactor.text(str(err)),
                        idempotency_key=key)
    except BaseException as err:  # a template, a config value or odd event data
        if not run.held(err):
            raise
        message = redactor.text("%s: %s" % (type(err).__name__, err))
        return run.note("failed", detection, action, "build_error", message,
                        idempotency_key=key)
    if sink_type.secret_url:
        redactor.add(request.url)
    shown_url = redactor.url(request.url, secret=sink_type.secret_url)
    transport = run.transport if run.transport is not None else _default_transport()
    retries = sink.max_retries if max_retries is None else max_retries
    attempts_allowed = 1 if _is_half_open(run) else retries + 1
    attempts = []  # type: List[Dict[str, Any]]
    outcome = Outcome(False, False, "not attempted")
    status_code = None  # type: Optional[int]
    retry_after = None  # type: Optional[float]
    reason = None  # type: Optional[str]
    halted = False

    for attempt in range(1, attempts_allowed + 1):
        started = run.clock.now()
        response = None  # type: Optional[Response]
        signed = request
        try:
            signed = sink_type.sign(request, config, started)
            response = transport(signed)
            if not isinstance(response, Response):
                response = Response(int(getattr(response, "status", 0)),
                                    dict(getattr(response, "headers", {}) or {}),
                                    getattr(response, "body", b"") or b"")
            outcome = sink_type.interpret(response)
            reason = None if outcome.ok else "http_%d" % response.status
        except UrlNotAllowed as err:
            outcome, reason = Outcome(False, False, str(err)), "url_not_allowed"
        except PermanentTransportError as err:
            outcome, reason = Outcome(False, False, str(err)), "transport_refused"
        except (TransportError, OSError) as err:
            text = str(err) if isinstance(err, SinkError) else \
                ("timed out" if "timed out" in str(err).lower() or
                 type(err).__name__.lower().endswith("timeout") else type(err).__name__)
            outcome, reason = Outcome(False, True, text), "transport_error"
        except BaseException as err:  # a bug in a transport must not escape or loop
            if not run.held(err):
                raise
            outcome, reason = Outcome(False, False, type(err).__name__), "internal_error"
        finished = run.clock.now()
        status_code = response.status if response is not None else None
        last = attempt == attempts_allowed
        delay = None  # type: Optional[float]
        if not outcome.ok and outcome.retryable and not last:
            delay = min(sink.backoff_max, sink.backoff_base * (2 ** (attempt - 1)))
            delay *= 0.5 + 0.5 * float(run.rng())
            # 429 and 503 carry Retry-After by the HTTP standard. A sink may also call a
            # 403 retryable (GitHub's secondary rate limit), and then the header counts.
            wanted = parse_retry_after(response.header("retry-after"), finished) \
                if response is not None and response.status in (403, 429, 503) else None
            if wanted is not None:
                retry_after = wanted
                if wanted > sink.max_retry_after:
                    delay, reason = None, "retry_after_too_long"
                else:
                    delay = wanted
        record = dict(
            sink.public(), delivery_id=key, time=_iso(started), attempt=attempt,
            max_attempts=attempts_allowed, action=action,
            event=event_name(detection, rendered),
            detection_id=str(detection.get("detection_id") or ""),
            rule_id=str(detection.get("rule_id") or ""),
            status="delivered" if outcome.ok else "failed",
            will_retry=delay is not None,
            http_status=status_code,
            latency_ms=int(round(max(0.0, finished - started) * 1000)),
            error=None if outcome.ok else redactor.text(outcome.error or "failed"),
            response_snippet=redactor.snippet(response.body) if response is not None else "",
            request={"method": request.method, "url": shown_url, "bytes": len(signed.body)},
        )
        if delay is not None:
            record["retry_in_seconds"] = round(delay, 3)
        if rendered.template_errors:
            record["template_errors"] = [redactor.text(item) for item in rendered.template_errors]
        attempts.append(record)
        _emit(run.log, record)
        if outcome.ok or delay is None:
            break
        run.clock.sleep(delay)
        if run.halted():
            # The caller stops. The attempts that were made stand; no other follows,
            # and the sink is not held to account for a delivery that was cut short.
            halted, reason = True, "shutdown"
            outcome = Outcome(False, False, "%s: %s" % (STOPPED, outcome.error or "failed"))
            break

    counts = not halted and status_code not in NOT_SINK_FAULT and reason not in (
        "url_not_allowed", "internal_error")
    _breaker_record(run, outcome.ok, counts)
    if outcome.ok:
        with run.state.lock:
            run.state.delivered[key] = run.clock.now()
            if len(run.state.delivered) > 50000:
                cutoff = run.clock.now() - IDEMPOTENCY_TTL
                for old in [k for k, t in run.state.delivered.items() if t < cutoff]:
                    del run.state.delivered[old]
    return run.result(
        "delivered" if outcome.ok else "failed", detection, action,
        reason=None if outcome.ok else reason,
        error=None if outcome.ok else redactor.text(outcome.error or "failed"),
        http_status=status_code, attempts=attempts, idempotency_key=key,
        retry_after=None if outcome.ok else retry_after,
        template_errors=[redactor.text(item) for item in rendered.template_errors])


def _compact(detection: Dict[str, Any], base_url: Optional[str]) -> Dict[str, Any]:
    """The few facts of an alert that a digest or summary lists."""
    return {"detection_id": detection.get("detection_id") or "",
            "rule_id": detection.get("rule_id") or "",
            "rule_name": detection.get("rule_name") or "",
            "severity": normal_severity(detection.get("severity")),
            "title": detection.get("title") or detection.get("rule_name") or "",
            "count": detection.get("count", 1), "time": detection.get("_time") or "",
            "url": alert_url(detection, base_url) or ""}


def _bundle(run: _Run, items: List[Dict[str, Any]], kind: str, total: int,
            full: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """A synthetic detection standing for several alerts (`kind` is digest or summary)."""
    by_severity = {}  # type: Dict[str, int]
    by_rule = {}  # type: Dict[str, int]
    tags = []  # type: List[str]
    for item in items:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
        by_rule[item["rule_id"]] = by_rule.get(item["rule_id"], 0) + 1
    for record in full or []:
        for tag in record.get("tags") or []:
            if tag not in tags and len(tags) < 20:
                tags.append(str(tag))
    identity = hashlib.sha256(("%s|%s|%s" % (run.sink.id, kind, "|".join(
        str(item["detection_id"]) for item in items))).encode("utf-8")).hexdigest()[:20]
    severity_text = ", ".join("%s %d" % (name, by_severity[name])
                              for name in reversed(SEVERITIES) if name in by_severity)
    top_rules = sorted(by_rule.items(), key=lambda pair: (-pair[1], pair[0]))[:10]
    now = run.clock.now()
    bundle = {
        "_time": _iso(now), "_type": "trailgrep:detection",
        "detection_id": "%s_%s" % (kind, identity),
        "rule_id": "trailgrep.%s" % ("digest" if kind == "digest" else "rate-limit"),
        "rule_name": "Alert digest" if kind == "digest" else "Rate limit summary",
        "severity": highest_severity(items), "status": "active", "tags": tags,
        "count": total, "window_start": items[0]["time"] if items else _iso(now),
        "window_end": items[-1]["time"] if items else _iso(now),
        "fields": [{"label": "By severity", "value": severity_text},
                   {"label": "Rules", "value": ", ".join("%s (%d)" % pair for pair in top_rules)}],
        "alerts": items, "digest": True,
    }  # type: Dict[str, Any]
    if kind == "digest":
        bundle["detections"] = list(full or [])
    else:
        bundle["rate_limit_summary"] = True
        bundle["suppressed_count"] = total
    return bundle


def _flush_summary(run: _Run, force: bool = False) -> Optional[DeliveryResult]:
    """Send the rate-limit summary once its minute is over (or now, with `force`)."""
    with run.state.lock:
        rate = run.state.rates.get(run.sink.id)
        if not rate or not rate["held_count"]:
            return None
        if not force and run.clock.now() - rate["start"] < RATE_WINDOW:
            return None
        taken = run.state.closing("summary", run.sink.id, MAX_HELD)
        if taken is False:
            return None                 # the journal cannot be asked now: at the next flush
        held, total, batch = rate["held"], rate["held_count"], None
        if taken is not None:
            # What the journal says is held here, and what was counted while it could
            # not be written. Nothing of either: another process has taken them over.
            batch, written, count = taken
            held = (list(written) + list(rate.get("loose") or []))[:MAX_HELD]
            total = count + int(rate.get("loose_count") or 0)
        run.state.rates[run.sink.id] = {"start": run.clock.now(), "sent": 1 if total else 0,
                                        "held": [], "held_count": 0}
        if not total:
            return None
    return _send_summary(run, held, total, batch)


def _on_its_way(run: _Run, kind: str, batch: Optional[str], alerts: List[Dict[str, Any]],
                total: int, message: Dict[str, Any]) -> DeliveryResult:
    """Send one digest or summary: `message` is what goes out, a bundle or the one
    alert of a digest. Its alerts are in no list of the state while it is sent, so it
    is listed there itself (`DeliveryState.sending`) until the send is over: a holder
    that stops meanwhile finds it. The result names the alerts it stood for, their
    batch in the journal, and whether the holder gave it up.

    The send can be broken off by something that is no outcome. When the caller is
    interrupted (what was raised is no `Exception`, and it gave no `guard`), the
    message goes back to what is to be sent again as it was (`DeliveryState.
    interrupted`) and the interrupt is raised. Anything else is a failed delivery of
    the message, which is not sent again: whoever records the result says so of every
    alert in it."""
    flying = {"kind": kind, "batch": batch, "alerts": alerts, "total": total, "lost": False}
    with run.state.lock:
        run.state.sending.setdefault(run.sink.id, []).append(flying)
    try:
        result = _send(run, message, "trigger",
                       idempotency_key(run.sink.id, message, "trigger"))
    except BaseException as err:
        if not run.held(err):
            with run.state.lock:
                if not flying["lost"]:
                    run.state.interrupted.setdefault(run.sink.id, []).append(
                        (kind, batch, alerts, total))
            raise
        result = run.note("failed", message, "trigger", "internal_error", type(err).__name__)
    finally:
        with run.state.lock:
            left = [one for one in run.state.sending.get(run.sink.id) or []
                    if one is not flying]
            if left:
                run.state.sending[run.sink.id] = left
            else:
                run.state.sending.pop(run.sink.id, None)
    result.batch, result.kind, result.alerts = batch, kind, alerts
    result.lost = bool(flying["lost"])
    return result


#: What a held alert carries for whoever records it and that no message lists: the id
#: of its alert in Trailgrep.
PRIVATE = ("alert_id",)


def _listed(held: Dict[str, Any]) -> Dict[str, Any]:
    """An alert that was held back for a summary, as the summary lists it."""
    return {key: value for key, value in held.items() if key not in PRIVATE}


def _send_summary(run: _Run, held: List[Dict[str, Any]], total: int,
                  batch: Optional[str]) -> DeliveryResult:
    """One rate-limit summary. `batch` is the journal's name for the alerts in it."""
    bundle = _bundle(run, [_listed(item) for item in held], "summary", total)
    return _on_its_way(run, "summary", batch, held, total, bundle)


def _rate_limited(run: _Run, detection: Dict[str, Any], summary: bool = True) -> bool:
    """Count this message against the sink's minute. True when it must be held back.

    summary: the message is an alert, which is counted for the summary of the minute
    and listed in it when it is held back. Not so a resolve: it is not an alert that
    was held back, and a summary that named it would be all that ever came of it. It
    is held back all the same and nothing is kept of it here: the result says
    `rate_limited`, and the caller sees to it that it is sent later."""
    limit = run.sink.rate_limit_per_minute
    if not limit:
        return False
    with run.state.lock:
        now = run.clock.now()
        rate = run.state.rates.get(run.sink.id)
        if summary and rate is None and run.state.holds("summary", run.sink.id, detection):
            # Nothing is known here of this sink, and the journal has this alert as
            # held back for its summary: a process that was killed held it back and
            # did not get to say so. It stays where it is, and is counted there.
            return True
        if rate is None or (now - rate["start"] >= RATE_WINDOW and not rate["held_count"]):
            rate = {"start": now, "sent": 0, "held": [], "held_count": 0}
            run.state.rates[run.sink.id] = rate
        if rate["sent"] < limit:
            rate["sent"] += 1
            return False
        if not summary:
            return True
        compact = _compact(detection, run.base_url)
        if detection.get("alert_id"):
            # Not sent (`PRIVATE`): the records of this alert name it, also the one
            # that says what became of the summary.
            compact["alert_id"] = detection["alert_id"]
        # Written before it is counted. When it cannot be written it is counted all the
        # same: sending it would break the limit, and the count is right while the
        # process lives. Such a one is remembered apart (`loose`), because the summary
        # is made from what the journal holds.
        kept = run.state.keep("summary", run.sink.id, rate["start"], compact)
        if kept is AGAIN:
            return True                 # it is held for this summary already
        if not kept:
            rate["loose_count"] = int(rate.get("loose_count") or 0) + 1
            if len(rate.setdefault("loose", [])) < MAX_HELD:
                rate["loose"].append(compact)
        rate["held_count"] += 1
        if len(rate["held"]) < MAX_HELD:
            rate["held"].append(compact)
        return True


def _flush_digest(run: _Run, force: bool = False) -> Optional[DeliveryResult]:
    """Send the open digest once its window is over (or now, with `force`)."""
    with run.state.lock:
        digest = run.state.digests.get(run.sink.id)
        if not digest or not digest["items"]:
            return None
        if not force and run.clock.now() - digest["opened_at"] < run.sink.digest_seconds:
            return None
        taken = run.state.closing("digest", run.sink.id)
        if taken is False:
            return None                 # the journal cannot be asked now: at the next flush
        items, batch = digest["items"], None
        del run.state.digests[run.sink.id]
        if taken is not None:
            # What the journal says is held here, in its order. Nothing: another
            # process has taken these alerts over, and it sends them.
            batch, items, _count = taken
            if not items:
                return None
    return _send_digest(run, items, batch)


def _send_digest(run: _Run, items: List[Dict[str, Any]],
                 batch: Optional[str]) -> DeliveryResult:
    """One digest with these alerts. `batch` is the journal's name for them. The same
    alerts in the same order give the same message id and so the same idempotency key:
    a digest that is sent again after a kill can be told from a new one."""
    if len(items) == 1:  # one alert needs no digest wrapper
        return _on_its_way(run, "digest", batch, items, 1, items[0])
    bundle = _bundle(run, [_compact(item, run.base_url) for item in items], "digest",
                     len(items), items)
    result = _on_its_way(run, "digest", batch, items, len(items), bundle)
    if result.ok:
        with run.state.lock:
            for item in items:
                run.state.delivered[idempotency_key(run.sink.id, item, "trigger")] = \
                    run.clock.now()
    return result


def _resume(run: _Run) -> List[DeliveryResult]:
    """Send what was being sent to this sink when the process that held it was killed
    (`DeliveryState.interrupted`), as it was and without waiting for a window: the
    destination may have accepted it already, and the same alerts give the same
    idempotency key."""
    results = []  # type: List[DeliveryResult]
    while not run.halted():
        with run.state.lock:
            waiting = run.state.interrupted.get(run.sink.id)
            if not waiting:
                run.state.interrupted.pop(run.sink.id, None)
                return results
            kind, batch, items, total = waiting[0]
            if run.state.journal is not None:
                # As the journal has it now. Nothing: another process took it over,
                # or its outcome is recorded, and it is not sent from here.
                found = run.state.resuming(batch, MAX_HELD if kind == "summary" else None)
                if found is False:
                    return results      # the journal cannot be asked now
                items, total = found
            waiting.pop(0)
        if not items:
            continue
        if kind == "summary":
            results.append(_send_summary(run, items[:MAX_HELD], total, batch))
        else:
            results.append(_send_digest(run, items, batch))
    return results


def _prepare(run: _Run, detection: Dict[str, Any], action: str) -> Optional[DeliveryResult]:
    """Resolve the sink type and validate the config. Returns a failure result, or None."""
    try:
        run.sink_type = get_sink_type(run.sink.type)
        run.config = run.sink_type.validate(run.sink.config, run.sink.allow_private,
                                            run.sink.allow_http)
    except SinkConfigError as err:
        return run.note("failed", detection, action, err.code, str(err))
    return None


def _deliver(run: _Run, detection: Dict[str, Any], action: str, force: bool) -> DeliveryResult:
    sink = run.sink
    if action not in ("trigger", "resolve"):
        return run.note("failed", detection, action, "invalid_action",
                        "action must be trigger or resolve")
    if not sink.enabled and not force:
        return run.note("skipped", detection, action, "sink_disabled")
    failure = _prepare(run, detection, action)
    if failure is not None:
        return failure
    assert run.sink_type is not None
    if not force:
        if detection.get("suppressed"):
            return run.note("skipped", detection, action, "suppressed")
        if detection.get("status") == "staging":
            return run.note("skipped", detection, action, "staging_rule")
        reason = routing_reason(detection, sink)
        if reason:
            return run.note("skipped", detection, action, reason)
    if action == "resolve" and not (run.sink_type.supports_resolve and sink.send_resolved):
        return run.note("skipped", detection, action, "resolve_not_supported")
    key = idempotency_key(sink.id, detection, action)
    flushed = []  # type: List[DeliveryResult]
    if not force:
        with run.state.lock:
            seen = run.state.delivered.get(key)
        if seen is not None and run.clock.now() - seen < IDEMPOTENCY_TTL:
            return run.note("duplicate", detection, action, "already_delivered",
                            idempotency_key=key)
        if _breaker_blocks(run):
            return run.note("circuit_open", detection, action, "circuit_open",
                            idempotency_key=key)
        flushed.extend(_resume(run))
        for flush in (_flush_summary, _flush_digest):
            done = None if run.halted() else flush(run)
            if done is not None:
                flushed.append(done)
        if run.halted():
            # The caller's time was over before this alert had its turn: it is not
            # held, not counted and not sent.
            return run.note("failed", detection, action, "shutdown", NOT_BEGUN,
                            idempotency_key=key, flushed=flushed)
        if flushed and _breaker_blocks(run):
            return run.note("circuit_open", detection, action, "circuit_open",
                            idempotency_key=key, flushed=flushed)
        bypass = sink.digest_bypass_severity and severity_rank(detection.get("severity")) >= \
            severity_rank(sink.digest_bypass_severity)
        if action == "trigger" and sink.digest_seconds > 0 and not bypass:
            with run.state.lock:
                digest = run.state.digests.get(sink.id) or {"opened_at": run.clock.now(),
                                                            "items": []}
                # Written before it is held, and under the lock, so that what the
                # journal has and what is here are the same alerts in the same order.
                held = run.state.keep("digest", sink.id, digest["opened_at"], detection)
                full = False
                if held and held is not AGAIN:
                    run.state.digests[sink.id] = digest
                    digest["items"].append(detection)
                    full = len(digest["items"]) >= sink.digest_max
            if held:
                filled = _flush_digest(run, force=True) if full else None
                if filled is not None:
                    flushed.append(filled)
                result = run.note("queued", detection, action, "digest",
                                  idempotency_key=key, flushed=flushed)
                result.filled = filled
                return result
            # The journal could not write it. Held in memory only, a kill would lose
            # it, so it is not held: it goes out now, on its own.
        if _rate_limited(run, detection, summary=action == "trigger"):
            return run.note("rate_limited", detection, action, "rate_limit",
                            idempotency_key=key, flushed=flushed)
    result = _send(run, detection, action, key, max_retries=min(1, sink.max_retries)
                   if detection.get("test") else None)
    result.flushed = flushed
    return result


def _checked(detection: Any, sink: Any) -> Tuple[Dict[str, Any], SinkView,
                                                 Optional[Tuple[str, str]]]:
    """Read the two records a delivery needs. A value that is not a record at all is
    reported as a failed delivery, because `deliver` must not raise."""
    wrong = None  # type: Optional[Tuple[str, str]]
    try:
        record = normal_detection(detection)
    except TypeError:
        record, wrong = {}, ("invalid_detection", "the detection must be an object")
    try:
        view = sink if isinstance(sink, SinkView) else SinkView(sink)
    except TypeError:
        view, wrong = SinkView({}), ("invalid_sink_config",
                                     "a sink must be an object with a type and a config")
    return record, view, wrong


def deliver(detection: Any, sink: Any, transport: Any = None,
            sleep: Optional[Callable[[float], Any]] = None, now: Any = None, *,
            action: str = "trigger", rule: Any = None, state: Optional[DeliveryState] = None,
            log: Any = None, rng: Optional[Callable[[], float]] = None, resolver: Any = None,
            base_url: Optional[str] = None, force: bool = False,
            halt: Optional[Callable[[], Any]] = None, guard: bool = False) -> DeliveryResult:
    """Deliver one detection to one sink. Never raises for a delivery problem.

    transport  callable(Request) -> Response. Default: real network, SMTP and sockets.
    sleep      callable(seconds) used between retries. Default: time.sleep.
    now        a callable returning the time, or a fixed time. Default: the wall clock.
    action     "trigger" or "resolve".
    rule       the rule (dict or object), for its `alert` templates. Optional when the
               detection carries the same block under `alert`.
    state      a DeliveryState. Default: one shared per process.
    log        callable(record) or a list; receives one record per attempt.
    rng        callable() -> float in [0, 1) for retry jitter.
    resolver   callable(host, port) -> [addresses], for the DNS part of the URL check.
    base_url   the Trailgrep app URL, for the link back to the alert.
    force      skip routing, digest, rate limit, breaker and duplicate checks.
    halt       callable() -> true once the caller's time is over (it stops): no further
               attempt is made then, and the result is `failed` with the reason
               `shutdown` and the attempts that were made.
    guard      for a thread that must go on whatever happens: what is raised on the way
               that is no `Exception` (a `SystemExit` from a transport) is a failed
               delivery too, and is not raised.
    """
    record, view, wrong = _checked(detection, sink)
    run = _Run(view, transport, sleep, now, state, log, rng, resolver, rule, base_url, halt,
               guard)
    if wrong:
        return run.note("failed", record, action, wrong[0], wrong[1])
    try:
        return _deliver(run, record, action, force)
    except BaseException as err:  # last line of defence: evaluation must never be blocked
        if not run.held(err):
            raise
        return run.note("failed", record, action, "internal_error", type(err).__name__)


def resolve(detection: Any, sink: Any, transport: Any = None,
            sleep: Optional[Callable[[float], Any]] = None, now: Any = None,
            **options: Any) -> DeliveryResult:
    """Tell the destination that the alert is closed, where it has such a notion."""
    return deliver(detection, sink, transport, sleep, now, action="resolve", **options)


def deliver_all(detection: Any, sinks: Any, transport: Any = None,
                sleep: Optional[Callable[[float], Any]] = None, now: Any = None,
                **options: Any) -> List[DeliveryResult]:
    """Deliver one detection to several sinks. One sink failing does not stop the rest."""
    return [deliver(detection, sink, transport, sleep, now, **options) for sink in sinks]


def flush_due(sinks: Any, transport: Any = None,
              sleep: Optional[Callable[[float], Any]] = None, now: Any = None, *,
              state: Optional[DeliveryState] = None, log: Any = None,
              rng: Optional[Callable[[], float]] = None, resolver: Any = None,
              base_url: Optional[str] = None, force: bool = False,
              halt: Optional[Callable[[], Any]] = None,
              guard: bool = False) -> List[DeliveryResult]:
    """Send every digest whose window has closed and every rate-limit summary whose
    minute is over. Call it on a timer (every few seconds is enough). With `force`,
    everything pending is sent now, which is what a shutdown wants. `halt` says when
    the caller's time is over: nothing more is begun then, and what was not begun
    stays held. `guard` is for a thread that must go on whatever happens (see
    `deliver`)."""
    if isinstance(sinks, dict) or not isinstance(sinks, (list, tuple)):
        sinks = [sinks]
    results = []  # type: List[DeliveryResult]
    for sink in sinks:
        _record, view, wrong = _checked({}, sink)
        if wrong:
            continue
        run = _Run(view, transport, sleep, now, state, log, rng, resolver, None, base_url,
                   halt, guard)
        if run.halted():
            break
        try:
            if _prepare(run, {}, "trigger") is not None or _breaker_blocks(run):
                continue
            results.extend(_resume(run))
            for flush in (_flush_summary, _flush_digest):
                done = None if run.halted() else flush(run, force)
                if done is not None:
                    results.append(done)
        except BaseException as err:
            if not run.held(err):
                raise
            results.append(run.note("failed", {}, "trigger", "internal_error",
                                    type(err).__name__))
    return results


def test_detection(sink_name: str, now: float) -> Dict[str, Any]:
    """The detection `send_test` delivers. Every part of it says that it is a test."""
    record = sample_detection()
    record.update({
        "_time": _iso(now),
        "detection_id": "d_test_%d" % int(now * 1000),
        "rule_id": "trailgrep.test",
        "rule_name": "Trailgrep test alert",
        "description": "This is a test alert sent from the sink settings in Trailgrep. "
                       "No action is needed.",
        "severity": "info",
        "tags": ["trailgrep.test"],
        "group": {},
        "window_start": _iso(now - 300),
        "window_end": _iso(now),
        "count": 1,
        "title": "Test alert from Trailgrep",
        "fields": [{"label": "Sink", "value": sink_name}],
        "samples": [{"_time": _iso(now - 60), "_type": "trailgrep:test",
                     "message": "This event is synthetic."}],
        "test": True,
    })
    return record


test_detection.__test__ = False  # type: ignore  # not a pytest test


def send_test(sink: Any, transport: Any = None, sleep: Optional[Callable[[float], Any]] = None,
              now: Any = None, **options: Any) -> DeliveryResult:
    """Send a clearly marked test alert to `sink`, ignoring routing, digest and rate
    limit. The title starts with [TEST] and machine payloads carry `"test": true`."""
    view = _checked({}, sink)[1]
    moment = _Clock(now, sleep).now()
    options.pop("force", None)
    options.pop("action", None)
    return deliver(test_detection(view.name, moment), sink, transport, sleep, now, force=True,
                   **options)
