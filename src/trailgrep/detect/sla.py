"""Alert response targets and how well they are met.

    targets, problems = targets_of(app)          # per severity, in seconds
    sla_of(alert, targets, now)                  # the `sla` object of one alert
    metrics(alerts, targets, now, start, end, "severity")

**Targets.** One settings object, `alert_sla`, says per severity how long an alert may
wait to be acknowledged and to be resolved:

    {"critical": {"acknowledge": "15m", "resolve": "4h"},
     "high":     {"acknowledge": "1h",  "resolve": "1d"},
     "medium":   {"acknowledge": "4h",  "resolve": "3d"},
     "low":      {"acknowledge": "1d",  "resolve": "7d"}}

Those are the defaults. The stored setting (`PUT /v1/alerts/sla`, or the setting
`alert_sla`) or the configuration key `alert_sla` replaces them severity by severity; a
severity may give one of the two, and `null` for no target. A severity that is not
named has none (`info`). `validate` refuses what it cannot read and names the field. A
stored value that is not valid is not used: the defaults apply and `problems` says why.

**The clock.** It starts when the alert was opened: `opened_at` for an alert opened
from a check of past data (its `created_at` is the time of the data), else
`created_at`. `acknowledged_at` and `resolved_at` are stamped the first time each
happens and are kept when the alert is reopened (`reopened_count`), so a target that was
met stays met. An alert that was closed without being acknowledged was acknowledged
then.

**Breached and at risk.** A target is breached when the thing happened after it was
due, or has not happened and it is past due. An alert is at risk when a target is not
breached, the thing has not happened, and more than `AT_RISK_SHARE` of the time is gone.

This module reads alerts as they are handed to it. The route hands it the alerts the
caller may see (`trailgrep.server.visibility`), so the numbers are of those alerts only.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .alerting import epoch, iso
from .rules import format_span, parse_span

__all__ = ["DEFAULTS", "SEVERITIES", "GROUPS", "AGE_BUCKETS", "AT_RISK_SHARE", "SETTING",
           "SlaError", "validate", "targets_of", "targets_view", "sla_of", "metrics",
           "matches"]

SETTING = "alert_sla"
SEVERITIES = ("critical", "high", "medium", "low", "info")
KINDS = ("acknowledge", "resolve")
DEFAULTS: Dict[str, Dict[str, str]] = {
    "critical": {"acknowledge": "15m", "resolve": "4h"},
    "high": {"acknowledge": "1h", "resolve": "1d"},
    "medium": {"acknowledge": "4h", "resolve": "3d"},
    "low": {"acknowledge": "1d", "resolve": "7d"},
}
GROUPS = ("severity", "rule", "assignee", "source_type")
AT_RISK_SHARE = 0.75
MAX_TARGET_SECONDS = 366 * 86400
#: Open alerts by how long they have been open: `(name, up to this many seconds)`.
AGE_BUCKETS: Tuple[Tuple[str, Optional[float]], ...] = (
    ("under_1h", 3600.0), ("1h_to_4h", 4 * 3600.0), ("4h_to_1d", 86400.0),
    ("1d_to_7d", 7 * 86400.0), ("over_7d", None))

Targets = Dict[str, Dict[str, Optional[float]]]


class SlaError(ValueError):
    """An `alert_sla` value that cannot be used. `field` names what to change."""

    def __init__(self, message: str, field: Optional[str] = None):
        ValueError.__init__(self, message)
        self.message = message
        self.field = field


def _seconds(value: Any, field: str) -> Optional[float]:
    if value is None:
        return None
    seconds: Optional[float] = None
    if isinstance(value, str):
        seconds = parse_span(value)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = float(value)
    if seconds is None or not 1 <= seconds <= MAX_TARGET_SECONDS:
        raise SlaError("`%s` must be a duration such as 15m, 4h or 3d (at most 366 days), "
                       "a number of seconds, or null for no target." % field, field)
    return float(seconds)


def _defaults() -> Targets:
    out: Targets = {}
    for severity, entry in DEFAULTS.items():
        out[severity] = dict((kind, parse_span(entry[kind])) for kind in KINDS)
    return out


def validate(value: Any) -> Targets:
    """The targets a stored `alert_sla` value gives, on top of the defaults, in seconds.
    Raises `SlaError` for a value that cannot be read."""
    out = _defaults()
    if value is None:
        return out
    if not isinstance(value, dict):
        raise SlaError("`alert_sla` must be an object with one entry per severity, such as "
                       "{\"critical\": {\"acknowledge\": \"15m\", \"resolve\": \"4h\"}}.",
                       SETTING)
    for severity, entry in value.items():
        if severity not in SEVERITIES:
            raise SlaError("`%s` is not a severity. Use: %s." % (severity, ", ".join(SEVERITIES)),
                           str(severity))
        if entry is None:
            out[severity] = dict((kind, None) for kind in KINDS)
            continue
        if not isinstance(entry, dict):
            raise SlaError("`%s` must be an object with `acknowledge` and `resolve`, or null "
                           "for no targets." % severity, severity)
        for kind in entry:
            if kind not in KINDS:
                raise SlaError("`%s.%s` is not a target. Use `acknowledge` and `resolve`."
                               % (severity, kind), "%s.%s" % (severity, kind))
        merged = dict(out.get(severity) or dict((kind, None) for kind in KINDS))
        for kind in KINDS:
            if kind in entry:
                merged[kind] = _seconds(entry[kind], "%s.%s" % (severity, kind))
        if merged["acknowledge"] is not None and merged["resolve"] is not None \
                and merged["acknowledge"] > merged["resolve"]:
            raise SlaError("`%s.acknowledge` is longer than `%s.resolve`: an alert is "
                           "acknowledged before it is resolved." % (severity, severity),
                           "%s.acknowledge" % severity)
        out[severity] = merged
    return out


def targets_of(app: Any) -> Tuple[Targets, List[str]]:
    """The targets in force and what is wrong with the stored ones, if anything:
    `(targets, problems)`. The stored setting `alert_sla` comes first, then the
    configuration key of that name, then the defaults."""
    problems: List[str] = []
    for where, read in (("The stored setting `alert_sla`", _stored),
                        ("The configuration key `alert_sla`", _configured)):
        try:
            value = read(app)
        except Exception as err:  # noqa: BLE001 - then the next source or the defaults
            problems.append("%s could not be read: %s" % (where, err))
            continue
        if value is None:
            continue
        try:
            return validate(value), problems
        except SlaError as err:
            problems.append("%s is not used, so the default targets apply: %s"
                            % (where, err.message))
    return _defaults(), problems


def _stored(app: Any) -> Any:
    store = getattr(app, "store", None)
    if store is None or not store.exists("settings", SETTING):
        return None
    return store.get("settings", SETTING).body.get("value")


def _configured(app: Any) -> Any:
    config = getattr(app, "config", None)
    return config.get(SETTING) if hasattr(config, "get") else None


def targets_view(targets: Targets) -> Dict[str, Dict[str, Any]]:
    """The targets as durations and seconds, for a response."""
    out: Dict[str, Dict[str, Any]] = {}
    for severity in SEVERITIES:
        entry = targets.get(severity)
        if not entry:
            continue
        out[severity] = {}
        for kind in KINDS:
            seconds = entry.get(kind)
            out[severity][kind] = format_span(seconds) if seconds is not None else None
            out[severity][kind + "_seconds"] = int(seconds) if seconds is not None else None
    return out


# --------------------------------------------------------------------------- one alert


def _opened(alert: Dict[str, Any]) -> Optional[float]:
    for key in ("opened_at", "created_at", "time"):
        moment = epoch(alert.get(key))
        if moment is not None:
            return moment
    return None


def _done(alert: Dict[str, Any], kind: str) -> Optional[float]:
    """When the alert was first acknowledged or first resolved, if it was."""
    if kind == "acknowledge":
        found = epoch(alert.get("acknowledged_at"))
        if found is not None:
            return found
        return _done(alert, "resolve")          # closed without a separate acknowledge
    found = epoch(alert.get("resolved_at"))
    if found is None and alert.get("status") == "closed":
        found = epoch(alert.get("closed_at"))   # closed before `resolved_at` was stamped
    return found


def sla_of(alert: Dict[str, Any], targets: Targets, now: float) -> Dict[str, Any]:
    """The `sla` object of an alert view:

    `{acknowledge_due_at, resolve_due_at, acknowledge_breached, resolve_breached,
      breached, at_risk, acknowledge_seconds, resolve_seconds}`. A due time is null when
    the severity has no such target; `*_seconds` is how long it took, when it happened.
    """
    entry = targets.get(str(alert.get("severity"))) or {}
    opened = _opened(alert)
    out: Dict[str, Any] = {"breached": False, "at_risk": False}
    for kind in KINDS:
        target = entry.get(kind)
        done = _done(alert, kind)
        took = max(0.0, done - opened) if done is not None and opened is not None else None
        due = opened + target if opened is not None and target is not None else None
        breached = False
        if due is not None:
            breached = done > due if done is not None else float(now) > due
            if not breached and done is None and target and opened is not None \
                    and float(now) - opened > AT_RISK_SHARE * target:
                out["at_risk"] = True
        out[kind + "_due_at"] = iso(due) if due is not None else None
        out[kind + "_breached"] = bool(breached)
        out[kind + "_seconds"] = int(round(took)) if took is not None else None
        out["breached"] = out["breached"] or bool(breached)
    if out["breached"]:
        out["at_risk"] = False
    return out


def matches(alert: Dict[str, Any], wanted: str, targets: Targets, now: float) -> bool:
    """Whether an alert passes the list filter `sla=breached` or `sla=at_risk`."""
    found = sla_of(alert, targets, now)
    return bool(found["breached"]) if wanted == "breached" else bool(found["at_risk"])


# --------------------------------------------------------------------------- many alerts


def _spread(values: Sequence[float]) -> Dict[str, Any]:
    """Median, 90th percentile and mean of some durations, in whole seconds."""
    if not values:
        return {"count": 0, "median_seconds": None, "p90_seconds": None, "mean_seconds": None}
    ordered = sorted(values)

    def at(share: float) -> int:
        place = share * (len(ordered) - 1)
        low = int(place)
        high = min(low + 1, len(ordered) - 1)
        return int(round(ordered[low] + (ordered[high] - ordered[low]) * (place - low)))

    return {"count": len(ordered), "median_seconds": at(0.5), "p90_seconds": at(0.9),
            "mean_seconds": int(round(sum(ordered) / len(ordered)))}


def _key(alert: Dict[str, Any], group_by: str) -> Tuple[str, Optional[str]]:
    """`(key, label)` of an alert under a grouping."""
    if group_by == "rule":
        name = alert.get("rule_name")
        return str(alert.get("rule_id")), name if isinstance(name, str) else None
    if group_by == "assignee":
        return str(alert.get("assignee") or "unassigned"), None
    if group_by == "source_type":
        samples = [sample for sample in alert.get("samples") or [] if isinstance(sample, dict)]
        kind = samples[0].get("_type") if samples else None
        return (kind if isinstance(kind, str) and kind else "unknown"), None
    return str(alert.get("severity") or "unknown"), None


def _empty(key: Optional[str], label: Optional[str]) -> Dict[str, Any]:
    return {"key": key, "label": label, "opened": 0, "acknowledged": 0, "resolved": 0,
            "reopened": 0, "open": 0, "_ack": [], "_resolve": [],
            "sla": dict((kind, {"met": 0, "breached": 0, "pending": 0, "no_target": 0})
                        for kind in KINDS),
            "open_by_age": dict((name, 0) for name, _ in AGE_BUCKETS)}


def _add(entry: Dict[str, Any], alert: Dict[str, Any], found: Dict[str, Any],
         in_range: bool, now: float) -> None:
    if alert.get("status") != "closed":
        opened = _opened(alert)
        age = max(0.0, float(now) - opened) if opened is not None else 0.0
        entry["open"] += 1
        for name, limit in AGE_BUCKETS:
            if limit is None or age < limit:
                entry["open_by_age"][name] += 1
                break
    if not in_range:
        return
    entry["opened"] += 1
    entry["reopened"] += 1 if alert.get("reopened_count") else 0
    for kind, times, counter in (("acknowledge", "_ack", "acknowledged"),
                                 ("resolve", "_resolve", "resolved")):
        took = found[kind + "_seconds"]
        if took is not None:
            entry[counter] += 1
            entry[times].append(float(took))
        tally = entry["sla"][kind]
        if found[kind + "_due_at"] is None:
            tally["no_target"] += 1
        elif found[kind + "_breached"]:
            tally["breached"] += 1
        elif took is not None:
            tally["met"] += 1
        else:
            tally["pending"] += 1


def _finish(entry: Dict[str, Any]) -> Dict[str, Any]:
    entry["time_to_acknowledge"] = _spread(entry.pop("_ack"))
    entry["time_to_resolve"] = _spread(entry.pop("_resolve"))
    for kind in KINDS:
        tally = entry["sla"][kind]
        judged = tally["met"] + tally["breached"]
        # Of the alerts whose target is decided: met, or breached (also while still open).
        tally["met_percent"] = round(100.0 * tally["met"] / judged, 1) if judged else None
    return entry


def metrics(alerts: Iterable[Dict[str, Any]], targets: Targets, now: float,
            start: Optional[float] = None, end: Optional[float] = None,
            group_by: str = "severity") -> Dict[str, Any]:
    """How alerts were answered: `{"totals": {...}, "groups": [...], ...}`.

    Counted over the alerts opened in `[start, end)` (all of them without a range):
    `opened`, `acknowledged`, `resolved`, `reopened`, `time_to_acknowledge` and
    `time_to_resolve` (`count`, `median_seconds`, `p90_seconds`, `mean_seconds`), and
    per target `sla.acknowledge` / `sla.resolve` with `met`, `breached`, `pending`,
    `no_target` and `met_percent`. `open` and `open_by_age` count the alerts that are
    open now, whenever they were opened. `groups` has the same per value of `group_by`
    (`key`, and `label` for a rule), largest first.
    """
    if group_by not in GROUPS:
        raise SlaError("`group_by` must be one of: %s." % ", ".join(GROUPS), "group_by")
    totals = _empty(None, None)
    groups: Dict[str, Dict[str, Any]] = {}
    for alert in alerts:
        opened = _opened(alert)
        in_range = opened is not None and (start is None or opened >= start) \
            and (end is None or opened < end)
        if not in_range and alert.get("status") == "closed":
            continue
        found = sla_of(alert, targets, now)
        key, label = _key(alert, group_by)
        entry = groups.get(key)
        if entry is None:
            entry = groups[key] = _empty(key, label)
        _add(entry, alert, found, in_range, now)
        _add(totals, alert, found, in_range, now)
    totals = _finish(totals)
    del totals["key"], totals["label"]
    order = {name: number for number, name in enumerate(SEVERITIES)}
    listed = [_finish(entry) for entry in groups.values()]
    if group_by == "severity":
        listed.sort(key=lambda entry: (order.get(entry["key"], len(order)), entry["key"]))
    else:
        listed.sort(key=lambda entry: (-entry["opened"], -entry["open"], entry["key"]))
    return {"start": iso(start) if start is not None else None,
            "end": iso(end) if end is not None else None, "now": iso(now),
            "group_by": group_by, "totals": totals, "groups": listed,
            "age_buckets": [name for name, _ in AGE_BUCKETS],
            "sla_targets": targets_view(targets)}
