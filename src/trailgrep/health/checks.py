"""The health checks: sources, rules, sinks, the search engine, ingest delay and storage.

Each check is a function `(app, now) -> dict` that never raises. The dict has

- `id`, `name`: which part of the system this is;
- `level`: `ok`, `warn`, `fail` or `unknown`;
- `status`: the same thing in the words the web app shows (`ok`, `degraded`, `down`,
  `unknown`);
- `summary` (also under `detail`): what was found, in plain words;
- `fix`: what to do about it, or None when there is nothing to do;
- `headline`: a short phrase for the one-line summary of the whole system, or None;
- `items`, `total`: one row per source, rule or destination, for the checks that have
  rows; plus the facts of the check (free space, index count and so on).

A part is `fail` when none of it works (the engine does not answer, the disk is nearly
full, every source is failing) and `warn` when some of it needs attention. A service
that is not running gives `unknown`, never an error.

No check waits for ever (`trailgrep.health.probe`). The engine has
`TRAILGREP_HEALTH_ENGINE_SECONDS` to say that it is there and to list its indexes; one
that does not is `fail`, like one that refuses. A whole check has
`TRAILGREP_HEALTH_CHECK_SECONDS`; one that has not finished by then is `unknown` with
`unfinished` true, and the overall reading is then not `ok`.
"""

import inspect
import os
import shutil
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.core.timeutil import TimeError, parse_time
from trailgrep.store import timestamp

from . import probe

__all__ = [
    "CHECKS", "LEVELS", "STATUS_WORDS", "check_engine", "check_ingest", "check_rules",
    "check_sinks", "check_sources", "check_storage", "human_bytes", "human_duration",
    "make", "plural", "rules_for", "rules_in_brief", "rules_unnamed", "run_check", "worst",
]

LEVELS = ("ok", "warn", "fail", "unknown")
STATUS_WORDS = {"ok": "ok", "warn": "degraded", "fail": "down", "unknown": "unknown"}
_RANK = {"fail": 3, "warn": 2, "ok": 1, "unknown": 0}

DAY = 86400
#: Engine index names that hold the product's own records, not customer events.
SYSTEM_ENGINE_INDEXES = ("audit", "usage", "detections")
#: The most indexes the engine check describes one by one: the first so many by name
#: get a row in `per_index`, and they are the ones an engine that describes one index a
#: call is asked about. Every index is counted in `indexes` whatever this is; the answer
#: says how many have a row (`indexes_listed`) and how many the sums cover
#: (`indexes_counted`). `TRAILGREP_HEALTH_INDEXES_DESCRIBED`, from 1 to 10,000.
INDEXES_DESCRIBED_VARIABLE = "TRAILGREP_HEALTH_INDEXES_DESCRIBED"
DEFAULT_INDEXES_DESCRIBED = 200
INDEXES_DESCRIBED_LEAST, INDEXES_DESCRIBED_MOST = 1, 10000


def _indexes_described() -> int:
    """`TRAILGREP_HEALTH_INDEXES_DESCRIBED`, read once when the program starts: the
    default when it is not set or is no whole number, and never outside its range."""
    text = os.environ.get(INDEXES_DESCRIBED_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_INDEXES_DESCRIBED
    except ValueError:
        found = DEFAULT_INDEXES_DESCRIBED
    return max(INDEXES_DESCRIBED_LEAST, min(found, INDEXES_DESCRIBED_MOST))


MAX_INDEXES_DESCRIBED = _indexes_described()  # type: int
DELIVERY_SCAN = 5000
SINK_WARN_RATE = 0.05
SINK_FAIL_RATE = 0.5
RULE_SLOW_MS = 30000
RULE_SCAN = 1000
NEVER_FIRED_DAYS = 30
FREE_WARN_FRACTION = 0.10
FREE_WARN_BYTES = 5 * 1000 ** 3
FREE_FAIL_FRACTION = 0.03
FREE_FAIL_BYTES = 1000 ** 3
MAX_FILES_WALKED = 20000

# `warning` is a connection that runs and delivers data that is wrong: files given up
# on, events without a readable time or without normalized fields, wrapped JSON.
SOURCE_LEVELS = {"healthy": "ok", "waiting": "ok", "paused": "ok", "delayed": "warn",
                 "warning": "warn", "quiet": "warn", "failing": "fail"}
SOURCE_ORDER = ("failing", "quiet", "delayed", "warning", "waiting", "healthy", "paused")


def worst(levels: Sequence[str]) -> str:
    """The most serious of some levels; `unknown` only when nothing is known."""
    found = "unknown"
    for level in levels:
        if _RANK.get(level, 0) > _RANK[found]:
            found = level
    return found


def plural(count: int, one: str, many: Optional[str] = None) -> str:
    """`1 source`, `2 sources`."""
    return "%d %s" % (count, one if count == 1 else (many or one + "s"))


def human_bytes(count: Any) -> str:
    """`41.2 GB` (decimal units, as disks are sold)."""
    value = float(count or 0)
    for unit in ("bytes", "kB", "MB", "GB", "TB"):
        if value < 1000 or unit == "TB":
            if unit == "bytes":
                return "%d bytes" % int(value)
            return "%.1f %s" % (value, unit)
        value /= 1000.0
    return "%.1f TB" % value


def human_duration(seconds: Any) -> str:
    """`38 seconds`, `12 minutes`, `3 hours 40 minutes`, `2 days`."""
    total = int(max(0, float(seconds or 0)))
    if total < 60:
        return plural(total, "second")
    if total < 3600:
        return plural(total // 60, "minute")
    if total < DAY:
        hours, minutes = total // 3600, (total % 3600) // 60
        return plural(hours, "hour") + (" " + plural(minutes, "minute") if minutes else "")
    days, hours = total // DAY, (total % DAY) // 3600
    return plural(days, "day") + (" " + plural(hours, "hour") if hours else "")


def make(ident: str, name: str, level: str, summary: str, fix: Optional[str] = None,
         headline: Optional[str] = None, path: Optional[str] = None,
         **facts: Any) -> Dict[str, Any]:
    """One check result."""
    if level not in LEVELS:
        level = "unknown"
    out = {"id": ident, "name": name, "status": STATUS_WORDS[level], "level": level,
           "summary": summary, "detail": summary, "fix": fix, "headline": headline,
           "path": path}  # type: Dict[str, Any]
    out.update(facts)
    return out


def _words(err: BaseException, limit: int = 300) -> str:
    text = " ".join(str(err).split()) or type(err).__name__
    return text[:limit]


def _epoch(value: Any) -> Optional[float]:
    """Epoch seconds of an RFC 3339 text or a number; None when it is neither."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str) or not value:
        return None
    try:
        return parse_time(value).timestamp()
    except (TimeError, ValueError, OverflowError, TypeError):
        return None


def _stamp(value: Any) -> Optional[str]:
    moment = _epoch(value)
    return timestamp(moment)[:19] + "Z" if moment is not None else None


def _rows(value: Any) -> Optional[List[Dict[str, Any]]]:
    """A list of dicts from what a service returned: a list, or `{"items": [...]}`."""
    if isinstance(value, Mapping):
        value = value.get("items")
    if not isinstance(value, (list, tuple)):
        return None
    return [dict(item) for item in value if isinstance(item, Mapping)]


def _did_not_start(app: Any, name: str) -> Optional[str]:
    """Why the service `name` did not start, when it was to start and failed
    (`app.services_failed`, kept by `trailgrep.api.services`). None when it runs, or is
    simply not part of this process: that is `unknown`, a failed start is `fail`."""
    failed = getattr(app, "services_failed", None)
    why = failed.get(name) if isinstance(failed, Mapping) else None
    return why if isinstance(why, str) and why else None


_START_FIX = ("Remove the cause and restart the server; the server log has the full "
              "error. A database of the data directory that cannot be opened is put back "
              "from a backup with `trailgrep restore`.")


def _call_first(service: Any, names: Sequence[str]) -> Tuple[bool, Any]:
    """(found, value) of the first method of `service` that exists among `names`."""
    for name in names:
        method = getattr(service, name, None)
        if callable(method):
            return True, method()
    return False, None


# --------------------------------------------------------------------------- sources


def _source_rows(app: Any, service: Any) -> Optional[List[Dict[str, Any]]]:
    found, value = _call_first(service, ("health_all", "all_health", "health_list",
                                         "list_health"))
    if found:
        return _rows(value)
    one = getattr(service, "health", None)
    if not callable(one):
        return None
    rows = []
    for record in app.store.list_all("connections"):
        try:
            row = one(record.id)
            row = dict(row) if isinstance(row, Mapping) else {}
        except Exception as err:  # noqa: BLE001 - one source must not hide the others
            row = {"status": "unknown",
                   "reason": "Its health could not be read: %s" % _words(err)}
        row.setdefault("connection_id", record.id)
        row.setdefault("name", record.body.get("name"))
        row.setdefault("source_type", record.body.get("source_type"))
        rows.append(row)
    return rows


def _source_item(row: Mapping[str, Any]) -> Dict[str, Any]:
    status = str(row.get("status") or "unknown")
    lag = row.get("lag") if isinstance(row.get("lag"), Mapping) else {}
    return {
        "connection_id": row.get("connection_id") or row.get("id"),
        "name": row.get("name"),
        "source_type": row.get("source_type"),
        "status": status,
        "level": SOURCE_LEVELS.get(status, "unknown"),
        "reason": row.get("reason"),
        "warnings": list(row.get("warnings") or []),
        "last_event_at": row.get("last_event_at"),
        "lag_p50_seconds": row.get("lag_p50_seconds", lag.get("p50_seconds")),
        "lag_p95_seconds": row.get("lag_p95_seconds", lag.get("p95_seconds")),
        "events_1h": row.get("events_1h"),
        "bad_records_24h": row.get("bad_records_24h"),
    }


def check_sources(app: Any, now: float) -> Dict[str, Any]:
    """The sources: every connection's status, and what the intake service says is
    wrong with the syslog listeners that feed them (`IntakeService.trouble()`). A
    listener that is `failed` takes nothing in, a flusher that is not there stores
    late, and kept lines that could not be read were not stored; no connection reports
    any of them, so they are said here and the check is at least `warn` while they
    last."""
    found = _connection_sources(app, now)
    report = getattr(app.services.get("intake"), "trouble", None)
    wrong = list(report()) if callable(report) else []
    if not wrong:
        return found
    fixes = [entry["fix"] for entry in wrong]
    headlines = [entry["headline"] for entry in wrong]
    if found["level"] != "ok":      # what the sources say is wrong comes first
        fixes.insert(0, found["fix"])
        headlines.insert(0, found["headline"])
    if _RANK[found["level"]] < _RANK["warn"]:
        found["level"], found["status"] = "warn", STATUS_WORDS["warn"]
    found["summary"] = "; ".join([str(found["summary"]).rstrip(".")]
                                 + [entry["summary"] for entry in wrong])
    found["detail"] = found["summary"]
    found["fix"] = " ".join(text for text in fixes if text)
    found["headline"] = ", ".join(text for text in headlines if text)
    return found


def _connection_sources(app: Any, now: float) -> Dict[str, Any]:
    """Every connection's status, from the connections service."""
    name, path = "Sources", "/connections"
    service = app.services.get("connections")
    if service is None and _did_not_start(app, "connections"):
        return make("sources", name, "fail",
                    "The connections service did not start (%s), so no source is collected "
                    "and nothing is ingested." % _did_not_start(app, "connections"),
                    _START_FIX, "the connections service did not start", path,
                    items=[], total=0, counts={})
    if service is None:
        return make("sources", name, "unknown",
                    "The connections service is not running, so the state of the sources "
                    "is not known.",
                    "Start the server with the connections service. The server log says "
                    "why a service did not start.", path=path, items=[], total=0, counts={})
    rows = _source_rows(app, service)
    if rows is None:
        return make("sources", name, "unknown",
                    "The connections service does not report health.",
                    None, path=path, items=[], total=0, counts={})
    items = [_source_item(row) for row in rows]
    order = {status: place for place, status in enumerate(SOURCE_ORDER)}
    items.sort(key=lambda item: (order.get(item["status"], len(order)),
                                 str(item["name"] or ""), str(item["connection_id"] or "")))
    counts = {}  # type: Dict[str, int]
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    if not items:
        return make("sources", name, "ok", "No sources are connected yet.",
                    "Connect a source on the Connections page.", path=path,
                    items=[], total=0, counts={})
    summary = ", ".join("%d %s" % (counts[status], status)
                        for status in ("healthy", "warning", "delayed", "quiet", "failing",
                                       "waiting", "paused", "unknown") if counts.get(status))
    working = [item for item in items if item["status"] != "paused"]
    failing = counts.get("failing", 0)
    troubled = [item for item in items if item["level"] in ("warn", "fail")]
    if failing and failing == len(working):
        level = "fail"
    elif troubled:
        level = "warn"
    elif all(item["level"] == "unknown" for item in working) and working:
        level = "unknown"
    else:
        level = "ok"
    fix = None
    headline = None
    if troubled:
        first = troubled[0]
        fix = "Open the connection \"%s\": %s" % (first["name"] or first["connection_id"],
                                                 first["reason"] or "see its health tab.")
        parts = []
        for status in ("failing", "quiet", "delayed"):
            count = counts.get(status, 0)
            if count:
                parts.append("%s %s %s" % (plural(count, "source"),
                                           "is" if count == 1 else "are", status))
        wrong = counts.get("warning", 0)
        if wrong:
            parts.append("%s %s data that is wrong" % (
                plural(wrong, "source"), "delivers" if wrong == 1 else "deliver"))
        headline = ", ".join(parts)
    return make("sources", name, level, summary, fix, headline, path, items=items,
                total=len(items), counts=counts)


# ----------------------------------------------------------------------------- rules


def _mapping_attr(service: Any, name: str) -> Optional[Mapping[str, Any]]:
    for owner in (service, getattr(service, "evaluator", None)):
        value = getattr(owner, name, None) if owner is not None else None
        if isinstance(value, Mapping):
            return value
    return None


#: What a row of the detect service says that is counted from alerts.
_ALERT_FIGURES = ("alerts", "alerts_7d", "alerts_per_day", "false_positive_share", "closed_7d",
                  "closed_false_positive_share", "noisy", "last_fired_at", "never_fired")


def _takes(method: Any, name: str) -> bool:
    """True when `method` can be called with the keyword `name`."""
    try:
        parameters = inspect.signature(method).parameters
    except (TypeError, ValueError):
        return False
    return name in parameters or any(item.kind is item.VAR_KEYWORD
                                     for item in parameters.values())


def _rule_rows(app: Any, service: Any, now: float,
               visible: Any = None, view: Any = None) -> Optional[List[Dict[str, Any]]]:
    """Rule run state. From `detect.rule_health()` when the service has it; otherwise
    from the evaluator's `errors` and `last_run` maps joined with the stored rules.

    `visible` is `Visibility.alert` of a caller whose data scope is limited. What a row
    says of alerts then counts only the alerts it gives: the detect service counts that
    way (`rule_health(visible=...)`). From a service that cannot, the rows come without
    those figures, for a count of every alert is not shown to such a caller.

    `view` is that caller's `Visibility`. What a rule's evaluation made from events (the
    text of its last failure, what a first-seen rule has seen, what a catch-up found) is
    for a caller who reads whole every index the rule names: the detect service decides
    that (`rule_health(view=...)`). From a service that cannot, the rows come without
    them: a failure is told, and not its text."""
    if visible is not None or view is not None:
        method = getattr(service, "rule_health", None)
        if callable(method) and _takes(method, "visible") and _takes(method, "view"):
            return _rows(method(visible=visible, view=view))
        if callable(method) and _takes(method, "visible") and visible is not None:
            rows = _rows(method(visible=visible))
        else:
            rows = _rule_rows(app, service, now)
            for row in rows or []:
                for name in _ALERT_FIGURES:
                    row.pop(name, None)
                if row.get("status") == "never_fired":
                    row["status"] = None
        for row in rows or []:
            if row.get("last_error"):
                row["last_error"] = _ERROR_WITHHELD
            row["seen"] = row["catch_up"] = None
        return rows
    found, value = _call_first(service, ("rule_health", "rules_health"))
    if found:
        return _rows(value)
    errors = _mapping_attr(service, "errors")
    last_run = _mapping_attr(service, "last_run")
    if errors is None and last_run is None:
        return None
    rows = []
    for record in app.store.list("rules", None, RULE_SCAN).items:
        body = record.body
        if body.get("status") == "paused":
            continue
        error = (errors or {}).get(record.id)
        ran = (last_run or {}).get(record.id)
        ran = ran if isinstance(ran, Mapping) else {}
        error_text = error.get("error") if isinstance(error, Mapping) else error
        fired = app.store.count("alerts", {"rule_id": record.id})
        age = now - (_epoch(record.created_at) or now)
        rows.append({
            "rule_id": record.id, "name": body.get("name") or record.id,
            "rule_status": body.get("status"),
            "last_run_at": ran.get("time"),
            "last_error": str(error_text) if error_text else None,
            "last_error_at": error.get("time") if isinstance(error, Mapping) else None,
            "run_ms_p95": ran.get("ms_p95", ran.get("ms")),
            "errors_24h": None,
            "alerts": fired,
            "never_fired": fired == 0 and age >= NEVER_FIRED_DAYS * DAY
            and body.get("status") == "active",
        })
    return rows


#: What stands for the text of a rule's failure in a row made for one caller by a detect
#: service that cannot say whether the caller reads the indexes the rule names.
_ERROR_WITHHELD = "The rule failed at its last evaluation."


def _flag(value: Any) -> Optional[bool]:
    """A yes or no as the service gave it; None when it gave neither."""
    return value if isinstance(value, bool) else None


def _seen(row: Mapping[str, Any]) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """What a first-seen rule remembers, as the detect service gave it, and what the
    service says about it in words: the rule reached the most combinations it keeps, or
    its history could not be read whole. `(None, [])` for any other rule and for a
    service that does not say."""
    seen = row.get("seen")
    if not isinstance(seen, Mapping):
        return None, []
    notes = seen.get("notes")
    return dict(seen), [" ".join(note.split()) for note in
                        (notes if isinstance(notes, (list, tuple)) else [])
                        if isinstance(note, str) and note.strip()]


def _rule_item(row: Mapping[str, Any]) -> Dict[str, Any]:
    error = row.get("last_error") or None
    seen, notes = _seen(row)
    millis = row.get("run_ms_p95")
    slow = isinstance(millis, (int, float)) and not isinstance(millis, bool) \
        and millis > (row.get("slow_ms") or RULE_SLOW_MS)
    never = bool(row.get("never_fired"))
    given = str(row.get("status") or "")
    if error or given == "error":
        status, level = "error", "warn"
    elif slow or given == "slow":
        status, level = "slow", "warn"
    elif never or given == "never_fired":
        status, level = "never_fired", "ok"
    else:
        status, level = "ok", "ok"
    return {
        "rule_id": row.get("rule_id") or row.get("id"), "name": row.get("name"),
        "status": status, "level": level,
        "last_run_at": row.get("last_run_at"), "last_error": error,
        "last_error_at": row.get("last_error_at"),
        "run_ms_p95": millis, "errors_24h": row.get("errors_24h"),
        "never_fired": never or status == "never_fired",
        "last_fired_at": row.get("last_fired_at"), "alerts": row.get("alerts"),
        # What the detect service knows about a rule beyond its runs, passed on as it
        # is given (None when the service does not say): how noisy the rule is, whether
        # it is muted, what its last catch-up did and what it is waiting for.
        "alerts_per_day": row.get("alerts_per_day"),
        "false_positive_share": row.get("false_positive_share"),
        "noisy": _flag(row.get("noisy")),
        "muted": _flag(row.get("muted")),
        "catch_up": row.get("catch_up"),
        "waiting": row.get("waiting"),
        # A first-seen rule: how many combinations it remembers (`entries` of `cap`),
        # and in `notes` what an operator should know about that, in sentences. A rule
        # with a note still runs; it can raise an alert for something it had seen.
        "seen": seen,
        "notes": notes,
    }


_IMPAIRED_SUMMARY = "%s; the detection state is not being saved"
_IMPAIRED_FIX = "The detect service is impaired: %s"


def _impaired(result: Dict[str, Any], service: Any) -> Dict[str, Any]:
    """A detect service that runs without something it needs (its state file could not
    be opened: `service.impaired` says why) is trouble whatever its rules do: the part
    is at least `warn`, and says why and what to do."""
    why = getattr(service, "impaired", None)
    if not isinstance(why, str) or not why.strip():
        return result
    why = " ".join(why.split())
    if result["level"] in ("ok", "unknown"):
        result["level"], result["status"] = "warn", STATUS_WORDS["warn"]
    result["summary"] = result["detail"] = _IMPAIRED_SUMMARY % (result["summary"],)
    result["headline"] = result.get("headline") or "the detection state is not being saved"
    result["fix"] = _IMPAIRED_FIX % why
    result["impaired"] = why
    return result


def check_rules(app: Any, now: float, visible: Any = None, view: Any = None) -> Dict[str, Any]:
    """Rules that fail when they run, run slowly, or have never fired. `visible` and
    `view`: see `_rule_rows`; None counts every alert and tells everything, which is the
    reading all callers share."""
    name, path = "Detection rules", "/detections"
    service = app.services.get("detect")
    if service is None and _did_not_start(app, "detect"):
        return make("rules", name, "fail",
                    "The detect service did not start (%s), so rules are not being "
                    "evaluated and no alert is raised." % _did_not_start(app, "detect"),
                    _START_FIX, "the detect service did not start", path,
                    items=[], total=0, counts={})
    if service is None:
        return make("rules", name, "unknown",
                    "The detect service is not running, so rules are not being evaluated.",
                    "Start the server with the detect service. The server log says why a "
                    "service did not start.", path=path, items=[], total=0, counts={})
    rows = _rule_rows(app, service, now, visible, view)
    if rows is None:
        return make("rules", name, "unknown", "The detect service does not report rule runs.",
                    None, path=path, items=[], total=0, counts={})
    items = [_rule_item(row) for row in rows]
    order = {"error": 0, "slow": 1, "never_fired": 2, "ok": 3}
    items.sort(key=lambda item: (order[item["status"]], str(item["name"] or ""),
                                 str(item["rule_id"] or "")))
    counts = {}  # type: Dict[str, int]
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    if not items:
        return _impaired(make("rules", name, "ok", "No rules are running yet.",
                              "Enable the starter rules on the Detections page.", path=path,
                              items=[], total=0, counts={}), service)
    summary, fix, headline, level = _rule_words(items)
    return _impaired(make("rules", name, level, summary, fix, headline, path,
                          items=items, total=len(items), counts=counts), service)


def _rule_words(items: List[Dict[str, Any]], alerts: bool = True
                ) -> Tuple[str, Optional[str], Optional[str], str]:
    """`(summary, fix, headline, level)` of the rules part, from its rows (at least
    one). With `alerts` False, without what is counted from alerts: how many rules
    never fired and how many are noisy."""
    counts = {}  # type: Dict[str, int]
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    errors, slow, never = (counts.get("error", 0), counts.get("slow", 0),
                           counts.get("never_fired", 0) if alerts else 0)
    parts = ["%d running" % len(items)]
    if errors:
        parts.append("%d with errors" % errors)
    if slow:
        parts.append("%d slow" % slow)
    if never:
        parts.append("%d never fired" % never)
    for word, key in (("noisy", "noisy"), ("muted", "muted"), ("waiting", "waiting")):
        count = sum(1 for item in items if item[key]) if alerts or key != "noisy" else 0
        if count:
            parts.append("%d %s" % (count, word))
    noted = [item for item in items if item["notes"]]
    if noted:
        parts.append("%d with an incomplete first-seen history" % len(noted))
    level = "fail" if errors == len(items) else "warn" if errors or slow else "ok"
    fix = None
    headline = None
    if errors:
        first = items[0]
        fix = "Fix the rule \"%s\": %s" % (first["name"] or first["rule_id"],
                                          first["last_error"] or "it fails when it runs.")
        headline = "%s %s errors" % (plural(errors, "rule"), "has" if errors == 1 else "have")
    elif slow:
        first = items[0]
        fix = ("Narrow the query of the rule \"%s\" or give it a longer interval; its runs "
               "take about %s." % (first["name"] or first["rule_id"],
                                   human_duration((first["run_ms_p95"] or 0) / 1000.0)))
        headline = "%s %s slow" % (plural(slow, "rule"), "is" if slow == 1 else "are")
    elif noted:
        # Not an error and not a warning: the rule runs. What it says is shown as it is.
        first = noted[0]
        fix = "Rule \"%s\": %s" % (first["name"] or first["rule_id"], first["notes"][0])
        if len(noted) > 1:
            more = len(noted) - 1
            fix += " %d more %s such a note; each rule's row shows its own." % (
                more, "rule has" if more == 1 else "rules have")
    elif never:
        fix = ("%s fired in %d days. Check that the source they read is connected and "
               "that their filter still matches its events."
               % ("1 rule has never" if never == 1 else "%d rules have never" % never,
                  NEVER_FIRED_DAYS))
    return ", ".join(parts), fix, headline, level


def rules_in_brief(result: Mapping[str, Any]) -> Dict[str, Any]:
    """The reading of the rules part with its words made again without what is counted
    from alerts ("3 never fired", "2 noisy"). The reading all callers share counts every
    alert, so where it is shown in brief to a caller whose data scope is limited (the
    parts of the overall reading, the history), it is shown like this. A reading
    without rows (no rule runs, the service is not there, the check did not finish)
    says nothing of alerts and is returned as it is."""
    out = dict(result)
    items = result.get("items")
    if not isinstance(items, list) or not items:
        return out
    # The fix quotes the error of a rule, which can repeat values of the events the rule
    # read: in brief the rule is named and its error is not quoted.
    summary, fix, _, _ = _rule_words([dict(item, last_error=None) for item in items],
                                     alerts=False)
    why = result.get("impaired")
    if isinstance(why, str) and why:
        summary, fix = _IMPAIRED_SUMMARY % summary, _IMPAIRED_FIX % why
    out["summary"] = out["detail"] = summary
    out["fix"] = fix
    return out


_UNNAMED_FIX = ("Someone whose role reads rules (`rules:read`) sees on this page which rules "
                "these are and what to do about each.")


def rules_unnamed(result: Mapping[str, Any]) -> Dict[str, Any]:
    """The reading of the rules part for a caller who may not read rules: its level, and
    in words how many rules run, fail and are slow. It has no rows, so it names no rule
    and gives no rule's error text, and like `rules_in_brief` it says nothing counted
    from alerts. The rule list is refused to such a caller; this says no more."""
    out = rules_in_brief(result)
    items = result.get("items")
    if not isinstance(items, list) or not items:
        return out
    counts = {}  # type: Dict[str, int]
    for item in items:
        if item.get("status") in ("error", "slow"):
            counts[item["status"]] = counts.get(item["status"], 0) + 1
    out["items"], out["counts"] = [], counts
    if out.get("fix") and not out.get("impaired"):
        out["fix"] = _UNNAMED_FIX       # the fix of a rule names it and quotes its error
    return out


def rules_for(app: Any, now: float, visible: Any, view: Any = None) -> Dict[str, Any]:
    """`check_rules` for one caller whose data scope is limited (`visible` is their
    `Visibility.alert`, `view` their `Visibility`), made when they ask. As in `run_check`,
    an error becomes `unknown` with the error in words; the shared reading is not shown
    in its place."""
    try:
        return check_rules(app, now, visible, view)
    except Exception as err:  # noqa: BLE001 - health answers, and not with a guess
        log = getattr(app, "log", None)
        if callable(log):
            log("health: the rules check for one caller failed: %s: %s"
                % (type(err).__name__, err))
        return make("rules", _NAMES.get("rules", "rules"), "unknown",
                    "This check could not run: %s" % _words(err),
                    "The error was written to the server log.", path="/settings/health")


# ----------------------------------------------------------------------------- sinks


def _recent_deliveries(app: Any,
                       since: float) -> Tuple[List[Tuple[float, Dict[str, Any]]], bool]:
    """Delivery records of the last day as (time, body), newest first, and whether the
    scan stopped before reading them all."""
    found = []
    cursor = None
    seen = 0
    while seen < DELIVERY_SCAN:
        page = app.store.list("deliveries", None, 1000, cursor, "desc")
        for record in page.items:
            seen += 1
            body = record.body if isinstance(record.body, dict) else {}
            when = _epoch(body.get("time"))
            if when is None:
                when = _epoch(record.created_at)
            if when is not None and when >= since:
                found.append((when, body))
        cursor = page.next_cursor
        if cursor is None:
            break
    found.sort(key=lambda pair: -pair[0])
    return found, cursor is not None


#: What to do when case messages have waited too long to be sent.
CASE_EVENTS_FIX = ("Case messages are sent by the process that does the background work, in "
                   "its job housekeeping.cases. See that this process runs, and read the "
                   "last error of the job in GET /v1/status and in the server log.")


def check_sinks(app: Any, now: float) -> Dict[str, Any]:
    """The alert destinations (`_deliveries`), and the case messages that wait to be
    sent to them: `case_events` is what the app says of its case events (the figures of
    `trailgrep.server.casenotify`, read through `app.case_events` because this package
    imports nothing of the server), None from an app that cannot say. When the oldest
    of them has waited longer than the server allows (`late`), the part is `warn` at
    least and says so."""
    found = _deliveries(app, now)
    read = getattr(app, "case_events", None)
    waiting = found["case_events"] = read() if callable(read) else None
    if not (isinstance(waiting, Mapping) and waiting.get("late")):
        return found
    text = "%s to be sent, the oldest for %s" % (
        plural(int(waiting.get("waiting") or 0), "case message waits", "case messages wait"),
        human_duration(waiting.get("oldest_seconds")))
    level = worst([found["level"], "warn"])
    found.update(level=level, status=STATUS_WORDS[level],
                 summary="%s; %s" % (found["summary"].rstrip("."), text),
                 headline=", ".join(part for part in (found.get("headline"), text) if part),
                 fix=". ".join(part for part in ((found.get("fix") or "").rstrip("."),
                                                 CASE_EVENTS_FIX) if part))
    found["detail"] = found["summary"]
    return found


def _deliveries(app: Any, now: float) -> Dict[str, Any]:
    """How often each alert destination failed in the last 24 hours, from the stored
    delivery records."""
    name, path = "Alert destinations", "/settings/sinks"
    recent, truncated = _recent_deliveries(app, now - DAY)
    sinks = {}  # type: Dict[str, Dict[str, Any]]
    for record in app.store.list("sinks", None, 500).items:
        body = record.body
        sinks[record.id] = {
            "sink_id": record.id, "name": body.get("name"),
            "kind": body.get("type") or body.get("kind"),
            "enabled": body.get("enabled", True) is not False,
            "delivered_24h": 0, "failures_24h": 0, "retries_24h": 0, "skipped_24h": 0,
            "last_delivery_at": None, "last_failure_at": None, "last_error": None,
            "last_outcome": None}
    for when, body in recent:  # newest first
        ident = str(body.get("sink_id") or body.get("sink_name") or "unknown")
        item = sinks.get(ident)
        if item is None:
            item = sinks[ident] = {
                "sink_id": body.get("sink_id"), "name": body.get("sink_name"),
                "kind": body.get("sink_type"), "enabled": True,
                "delivered_24h": 0, "failures_24h": 0, "retries_24h": 0, "skipped_24h": 0,
                "last_delivery_at": None, "last_failure_at": None, "last_error": None,
                "last_outcome": None}
        if item["name"] is None:
            item["name"] = body.get("sink_name")
        if item["kind"] is None:
            item["kind"] = body.get("sink_type")
        status = body.get("status")
        if status == "delivered":
            item["delivered_24h"] += 1
            if item["last_delivery_at"] is None:
                item["last_delivery_at"] = _stamp(when)
            if item["last_outcome"] is None:
                item["last_outcome"] = "delivered"
        elif status == "failed":
            item["failures_24h"] += 1
            if item["last_failure_at"] is None:
                item["last_failure_at"] = _stamp(when)
            if item["last_outcome"] is None:
                item["last_outcome"] = "failed"
                error = body.get("error") or body.get("reason")
                item["last_error"] = str(error) if error else "The delivery failed."
        elif status == "retrying":
            item["retries_24h"] += 1
        elif status == "skipped":
            item["skipped_24h"] += 1
    items = []
    for item in sinks.values():
        done = item["delivered_24h"] + item["failures_24h"]
        rate = float(item["failures_24h"]) / done if done else None
        item["deliveries_24h"] = done
        item["failure_rate"] = round(rate, 4) if rate is not None else None
        last_failed = item.pop("last_outcome") == "failed"
        if not item["enabled"]:
            status, level = "paused", "ok"
        elif not done:
            status, level = "idle", "ok"
        elif last_failed and (rate >= SINK_FAIL_RATE or not item["delivered_24h"]):
            status, level = "failing", "fail"
        elif rate > SINK_WARN_RATE or last_failed:
            status, level = "degraded", "warn"
        else:
            status, level = "healthy", "ok"
        item["status"], item["level"] = status, level
        items.append(item)
    order = {"failing": 0, "degraded": 1, "healthy": 2, "idle": 3, "paused": 4}
    items.sort(key=lambda item: (order[item["status"]], str(item["name"] or ""),
                                 str(item["sink_id"] or "")))
    counts = {}  # type: Dict[str, int]
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    facts = {"items": items, "total": len(items), "counts": counts, "window_seconds": DAY,
             "truncated": truncated}
    if not items:
        return make("sinks", name, "ok", "No alert destinations are set up yet.",
                    "Add a destination under Settings, Alert destinations, so alerts reach "
                    "someone.", path=path, **facts)
    failing, degraded = counts.get("failing", 0), counts.get("degraded", 0)
    busy = [item for item in items if item["deliveries_24h"]]
    labels = (("healthy", "delivering"), ("degraded", "with some failures"),
              ("failing", "failing"), ("idle", "with nothing to deliver"),
              ("paused", "disabled"))
    summary = ", ".join("%d %s" % (counts[status], label)
                        for status, label in labels if counts.get(status))
    level = "fail" if failing and failing == len(busy) else \
        "warn" if failing or degraded else "ok"
    fix = None
    headline = None
    if failing or degraded:
        first = items[0]
        fix = "Fix the destination \"%s\": %s of %s failed in 24 hours. Last error: %s" % (
            first["name"] or first["sink_id"], first["failures_24h"],
            plural(first["deliveries_24h"], "delivery", "deliveries"),
            first["last_error"] or "none recorded.")
        parts = []
        if failing:
            parts.append("%s %s failing" % (plural(failing, "alert destination"),
                                            "is" if failing == 1 else "are"))
        if degraded:
            parts.append("%s %s some deliveries" % (
                plural(degraded, "alert destination"),
                "is losing" if degraded == 1 else "are losing"))
        headline = ", ".join(parts)
    return make("sinks", name, level, summary, fix, headline, path, **facts)


# ---------------------------------------------------------------------------- engine


def _describe(engine: Any, names: Sequence[str]
              ) -> Tuple[Optional[int], Optional[int], List[Dict[str, Any]], int]:
    """(events, bytes, per index, indexes counted) when the engine can describe its
    indexes. At most `MAX_INDEXES_DESCRIBED` are asked about, one call each, and no
    more are listed, whether the engine describes them or not; the last figure says
    how many of `names` the two sums cover, so that sums over a part are never shown
    as the engine's."""
    describe = getattr(engine, "describe", None)
    if not callable(describe):
        return None, None, [{"name": name, "events": None, "size_bytes": None}
                            for name in list(names)[:MAX_INDEXES_DESCRIBED]], 0
    events = size = counted = 0
    rows = []
    for name in list(names)[:MAX_INDEXES_DESCRIBED]:
        row = {"name": name, "events": None, "size_bytes": None}  # type: Dict[str, Any]
        try:
            found = describe(name)
            if isinstance(found, Mapping):
                count = found.get("num_published_docs", found.get("events"))
                stored = found.get("size_published_splits", found.get("size_bytes"))
                if isinstance(count, (int, float)) and not isinstance(count, bool):
                    row["events"] = int(count)
                    events += int(count)
                if isinstance(stored, (int, float)) and not isinstance(stored, bool):
                    row["size_bytes"] = int(stored)
                    size += int(stored)
        except Exception:  # noqa: BLE001 - one index that cannot be described
            pass
        if row["events"] is not None and row["size_bytes"] is not None:
            counted += 1
        rows.append(row)
    if not any(row["events"] is not None or row["size_bytes"] is not None for row in rows):
        return None, None, rows, 0
    return events, size, rows, counted


def engine_provider(app: Any, engine: Any = None) -> Optional[str]:
    """Which search engine provider the app uses: what the engine says of itself
    (`name` in the engine contract), else the `engine` setting; None when neither says."""
    engine = getattr(app, "engine", None) if engine is None else engine
    named = getattr(engine, "name", None)
    if isinstance(named, str) and named:
        return named
    try:
        configured = app.config.get("engine")
    except Exception:  # noqa: BLE001 - an app without settings
        configured = None
    return configured if isinstance(configured, str) and configured else None


def _engine_title(provider: Optional[str]) -> str:
    """The provider as people write it (`Quickwit`), for the text of a fix."""
    from trailgrep.engine import provider_title
    return provider_title(provider)


def check_engine(app: Any, now: float) -> Dict[str, Any]:
    """Whether the search engine answers, and how many indexes and how much data it holds."""
    name, path = "Search engine", "/settings/health"
    engine = getattr(app, "engine", None)
    url = None
    try:
        url = app.config.get("engine_url")
    except Exception:  # noqa: BLE001
        pass
    where = " at %s" % url if url else ""
    provider = engine_provider(app, engine)
    fix = ("Check that %s is running%s and that `engine_url` in the configuration "
           "points at it." % (_engine_title(provider), where))
    if engine is None:
        return make("engine", name, "unknown", "No search engine is configured.", fix,
                    path=path, reachable=None, indexes=None)

    def answers() -> List[str]:
        alive = getattr(engine, "health", None)
        if callable(alive) and not alive():
            raise RuntimeError("it does not answer its health check")
        return list(engine.list_indexes())

    try:
        # Waited for no longer than the bound: an engine that hangs is unusable.
        names = probe.bounded(app, "check-engine-answers", answers, probe.ENGINE_SECONDS)
    except probe.NotAsked as err:       # not asked: that says nothing about the engine
        return make("engine", name, "unknown", "This check could not run: %s" % _words(err),
                    "The server has no thread to spare for this check. It is made again "
                    "with the next reading.", path=path, reachable=None, url=url,
                    provider=provider, indexes=None)
    except Exception as err:  # noqa: BLE001 - whatever went wrong, the engine is unusable
        return make("engine", name, "fail",
                    "The search engine%s cannot be used: %s" % (where, _words(err)), fix,
                    "the search engine does not answer", path, reachable=False, url=url,
                    provider=provider, indexes=None, system_indexes=None, events=None,
                    size_bytes=None, per_index=[])
    ordinary = sorted(item for item in names if item not in SYSTEM_ENGINE_INDEXES)
    verify = getattr(engine, "verify_index", None)
    if callable(verify):
        totals = dict(indexes=len(names), failed=0, unresolved=0, bytes=0,
                      events=0, segments=0, chunks=0)
        rows = []
        events = size = 0
        for item in sorted(names):
            try:
                state = verify(item)
            except Exception:  # no provider error text in a monitoring response
                totals["failed"] += 1
                state = None
            if state is not None:
                for key in ("segments", "chunks", "bytes", "events", "unresolved"):
                    totals[key] += state[key]
            if item not in SYSTEM_ENGINE_INDEXES:
                if state is not None:
                    events += state["events"]
                    size += state["bytes"]
                if len(rows) < MAX_INDEXES_DESCRIBED:
                    rows.append({"name": item, "events": state and state["events"],
                                 "size_bytes": state and state["bytes"]})
        app.index_verification = dict(totals, checked_at=now)
        if totals["failed"] or totals["unresolved"]:
            return make("engine", name, "fail", "Index publication cannot be verified.",
                        "Check storage access and run trailgrep engine verify --deep. "
                        "Preserve existing segments and checkpoints.",
                        "an index could not be verified", path, reachable=True,
                        provider=provider, indexes=len(ordinary), integrity=totals,
                        system_indexes=len(names) - len(ordinary), events=events,
                        size_bytes=size, per_index=rows, indexes_listed=len(rows))
        counted = len(ordinary)
    else:
        events, size, rows, counted = _describe(engine, ordinary)
    # The sums cover a part when the engine was asked about the first indexes only, or
    # when one of them could not be described: then they are a floor, and say so.
    partial = events is not None and counted < len(ordinary)
    summary = "Reachable, %s" % plural(len(ordinary), "index", "indexes")
    if events is not None:
        summary += ", %s%s events, %s" % ("at least " if partial else "",
                                          "{:,}".format(events), human_bytes(size))
    if partial:
        summary += " (counted in %d of them)" % counted
    # `per_index` has a row for the first indexes only: how many is said beside it, so
    # that a reader of the rows does not take them for every index.
    return make("engine", name, "ok", summary, None, None, path, reachable=True, url=url,
                provider=provider, indexes=len(ordinary),
                system_indexes=len(names) - len(ordinary), events=events, size_bytes=size,
                per_index=rows, indexes_listed=len(rows), partial=partial,
                indexes_counted=counted if events is not None else None)


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if value == value and value not in (float("inf"), float("-inf")) \
        else None


def _delay_rows(service: Any, now: float) -> Optional[List[Dict[str, Any]]]:
    """What the connections service says about the delay of each connection, or None
    when it has no such figure. The function is looked up by name and its answer is
    read key by key, so a service without it, or with fewer keys, is not an error."""
    method = getattr(service, "delays", None)
    if not callable(method):
        return None
    try:
        takes_now = "now" in inspect.signature(method).parameters
    except (TypeError, ValueError):
        takes_now = False
    return _rows(method(now=now) if takes_now else method())


def _delay_item(row: Mapping[str, Any]) -> Dict[str, Any]:
    """One entry of the connections service's `delays()` as this check shows it.

    The figure is under `delay` (null when nothing was measured). Whether the
    connection is late is the service's verdict and nothing else: `delayed` is true.
    This check does not compare the figure with a level of its own, so one slow window,
    a figure without a verdict and a paused connection are never late here."""
    figure = row.get("delay")
    figure = figure if isinstance(figure, Mapping) else {}
    high, median = _number(figure.get("p95")), _number(figure.get("p50"))
    paused = bool(row.get("paused"))
    events = _number(figure.get("measured_events"))
    sustained = figure.get("sustained")
    return {
        "connection_id": row.get("connection_id") or row.get("id"),
        "name": row.get("name"), "source_type": row.get("source_type"),
        "method": row.get("method"), "paused": paused,
        "delayed": row.get("delayed") is True and not paused and high is not None,
        "p50_seconds": median, "p95_seconds": high,
        "measured_events": int(events) if events is not None else None,
        "window": figure.get("window"), "window_start": figure.get("window_start"),
        "basis": figure.get("basis"),
        "expected_seconds": _number(figure.get("expected_seconds")),
        "sustained": sustained if isinstance(sustained, bool) else None,
    }


def check_ingest(app: Any, now: float) -> Dict[str, Any]:
    """How long after data became available it was indexed, for live data only.

    The figure is the connections service's (`delays()`): per connection, the delay of
    what it tailed in its newest measured window. The age of an event is not a delay: a
    backfill, a replay of old files, a new connection's first read and the demo data
    all hold old events that arrived on time, and none of them is measured. So this
    check does not read events at all, and without a measured delay it reports none.
    A connection is late when the service says so (`delayed`: above what is normal for
    the source for two windows in a row), never because of one slow window.
    """
    name, path = "Ingest", "/settings/health"
    facts = {"lag_p50_seconds": None, "lag_p95_seconds": None, "measured_events": 0,
             "measured_sources": 0, "delayed_sources": 0, "window": None, "basis": None,
             "source": None, "sources": [], "window_seconds": DAY}
    service = app.services.get("connections")
    if service is None:
        return make("ingest", name, "unknown",
                    "The connections service is not running, so the delay of incoming "
                    "data is not measured.",
                    "Start the server with the connections service. The server log says "
                    "why a service did not start.", path=path, **facts)
    try:
        rows = _delay_rows(service, now)
    except Exception as err:  # noqa: BLE001 - the health page must always load
        return make("ingest", name, "unknown",
                    "The delay of incoming data could not be read: %s" % _words(err),
                    "The sources check says what each connection is doing.", path=path,
                    **facts)
    if rows is None:
        return make("ingest", name, "unknown",
                    "The connections service does not report how long data takes to "
                    "arrive.", None, path=path, **facts)
    items = [_delay_item(row) for row in rows]
    measured = [item for item in items if item["p95_seconds"] is not None]
    measured.sort(key=lambda item: (-item["p95_seconds"], str(item["name"] or ""),
                                    str(item["connection_id"] or "")))
    facts["sources"] = measured
    if not items:
        return make("ingest", name, "ok",
                    "No sources are connected, so there is no delay to measure.", None,
                    path=path, **facts)
    if not measured:
        return make("ingest", name, "ok",
                    "No live data was measured in the last 24 hours. Backfills, replays "
                    "and demo data are not measured: old events that arrive on time are "
                    "not late.", None, path=path, **facts)
    late = [item for item in measured if item["delayed"]]
    slowest = (late or measured)[0]
    events = sum(item["measured_events"] or 0 for item in measured)
    facts.update(
        lag_p50_seconds=int(slowest["p50_seconds"] or 0),
        lag_p95_seconds=int(slowest["p95_seconds"]), measured_events=events,
        measured_sources=len(measured), delayed_sources=len(late),
        window=slowest["window"], basis=slowest["basis"],
        source={"connection_id": slowest["connection_id"], "name": slowest["name"]})
    label = slowest["name"] or slowest["connection_id"] or "one source"
    summary = "Delay p95 %s, median %s at the slowest source (%s); %s measured over %s" % (
        human_duration(slowest["p95_seconds"]), human_duration(slowest["p50_seconds"]),
        label, plural(len(measured), "source"), plural(events, "live event"))
    if not late:
        return make("ingest", name, "ok", summary, None, None, path, **facts)
    shown = human_duration(slowest["p95_seconds"])
    normal = ""
    if slowest["expected_seconds"]:
        normal = " Up to %s is normal for this source." % human_duration(
            slowest["expected_seconds"])
    fix = ("Data from \"%s\" is indexed about %s after it becomes available.%s Open the "
           "connection to see why it is behind." % (label, shown, normal))
    if len(late) == 1:
        headline = "data from 1 source is arriving %s late" % shown
    else:
        headline = "data from %d sources is arriving up to %s late" % (len(late), shown)
    return make("ingest", name, "warn", summary, fix, headline, path, **facts)


# --------------------------------------------------------------------------- storage


def _tree_size(root: str) -> Tuple[int, bool]:
    """(bytes under root, whether every file was counted)."""
    total = 0
    walked = 0
    for folder, _, files in os.walk(root):
        for item in files:
            walked += 1
            if walked > MAX_FILES_WALKED:
                return total, False
            try:
                total += os.lstat(os.path.join(folder, item)).st_size
            except OSError:
                continue
    return total, True


def check_storage(app: Any, now: float) -> Dict[str, Any]:
    """Free space where the data directory lives, and the size of the metadata store."""
    name, path = "Storage", "/settings/health"
    data_dir = None
    try:
        data_dir = app.config.get("data_dir")
    except Exception:  # noqa: BLE001
        pass
    facts = {"data_dir": data_dir, "free_bytes": None, "total_bytes": None,
             "free_fraction": None, "store_bytes": None, "data_dir_bytes": None,
             "data_dir_counted": None}
    if not data_dir or not isinstance(data_dir, str):
        return make("storage", name, "unknown",
                    "No data directory is configured, so free space is not known.",
                    "Set `data_dir` in the configuration.", path=path, **facts)
    try:
        usage = shutil.disk_usage(data_dir)
    except OSError as err:
        return make("storage", name, "fail",
                    "The data directory %s cannot be read: %s" % (data_dir, _words(err)),
                    "Create the folder and make it writable by the server, or point "
                    "`data_dir` at one that is.", "the data directory cannot be read",
                    path, **facts)
    store_bytes = 0
    for suffix in ("", "-wal", "-shm"):
        try:
            store_bytes += os.path.getsize(os.path.join(data_dir, "trailgrep.db" + suffix))
        except OSError:
            continue
    used, counted = _tree_size(data_dir)
    fraction = float(usage.free) / usage.total if usage.total else 0.0
    facts.update(free_bytes=int(usage.free), total_bytes=int(usage.total),
                 free_fraction=round(fraction, 4), store_bytes=store_bytes,
                 data_dir_bytes=used, data_dir_counted=counted)
    summary = "%s free of %s (%d%%) for %s; the data directory holds %s%s, the store %s" % (
        human_bytes(usage.free), human_bytes(usage.total), int(fraction * 100), data_dir,
        "" if counted else "at least ", human_bytes(used), human_bytes(store_bytes))
    fix = ("Free space on the disk that holds %s, shorten index retention, or move "
           "`data_dir` to a larger disk." % data_dir)
    if usage.free < FREE_FAIL_BYTES or fraction < FREE_FAIL_FRACTION:
        return make("storage", name, "fail", summary, fix,
                    "the disk is almost full (%s free)" % human_bytes(usage.free), path,
                    **facts)
    if usage.free < FREE_WARN_BYTES or fraction < FREE_WARN_FRACTION:
        return make("storage", name, "warn", summary, fix,
                    "the disk is filling up (%s free)" % human_bytes(usage.free), path,
                    **facts)
    return make("storage", name, "ok", summary, None, None, path, **facts)


# ------------------------------------------------------------------------- the table

#: id -> check function, in the order the page shows them.
CHECKS = (
    ("engine", check_engine),
    ("ingest", check_ingest),
    ("sources", check_sources),
    ("rules", check_rules),
    ("sinks", check_sinks),
    ("storage", check_storage),
)  # type: Tuple[Tuple[str, Callable[[Any, float], Dict[str, Any]]], ...]

_NAMES = {"engine": "Search engine", "ingest": "Ingest", "sources": "Sources",
          "rules": "Detection rules", "sinks": "Alert destinations", "storage": "Storage"}


def run_check(ident: str, check: Callable[[Any, float], Dict[str, Any]], app: Any,
              now: float) -> Dict[str, Any]:
    """Run one check, on a thread of its own, and wait for it no longer than
    `TRAILGREP_HEALTH_CHECK_SECONDS`. A check that raises becomes `unknown` with the
    error in words. So does one that has not finished: it says for how long it has
    been running and carries `unfinished`, and while it is out it is not started a
    second time."""
    log = getattr(app, "log", None)
    title = _NAMES.get(ident, ident)
    outcome = probe.probe(app, "check-%s" % ident).ask(lambda: check(app, now),
                                                       probe.CHECK_SECONDS)
    if not outcome.done:
        waited = probe.words(outcome.seconds)
        if callable(log):
            log("health: the %s check has not finished after %s" % (ident, waited))
        return make(ident, title, "unknown",
                    "This check has not finished: it has been running for %s, so the "
                    "state of this part is not known." % waited,
                    "Something this check asks does not answer: the search engine, the "
                    "disk of the data directory or a database in it. The other parts "
                    "and the server log say which.",
                    "the %s check does not finish" % title.lower(),
                    path="/settings/health", unfinished=True)
    if outcome.error is not None:
        err = outcome.error
        if callable(log):
            log("health: the %s check failed: %s: %s" % (ident, type(err).__name__, err))
        return make(ident, title, "unknown",
                    "This check could not run: %s" % _words(err),
                    "The error was written to the server log.", path="/settings/health")
    return outcome.value
