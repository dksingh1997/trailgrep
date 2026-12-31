"""The shapes the API returns for rules, alerts, exceptions, tests and backtests.

They are the stored records plus what the pages need next to them (docs/spec/api.md,
"Detections"; the fixtures under `web/mock/` show the same keys). A rule is returned as
its document, so what `GET /v1/rules/{id}` gives can be sent back with `PUT`; the keys
added for display are listed in `VIEW_KEYS` and are dropped again on the way in.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

import yaml

from .alerting import epoch, group_text, iso
from .plan import plan_rule
from .reports import tactic_name
from .rules import Rule, format_span

__all__ = ["rule_summary", "rule_view", "rule_yaml", "rule_kind", "alert_summary", "alert_view",
           "exception_view", "backtest_view", "test_view", "test_summary", "is_test_summary",
           "strip_view_keys", "VIEW_KEYS"]

#: Keys a rule view adds to the rule document. A write ignores them.
VIEW_KEYS = frozenset((
    "source_types", "techniques", "tactics", "hits_7d", "last_fired_at", "errors_24h",
    "last_error", "noise", "pack_id", "exceptions_count", "schedule", "runbook_url", "yaml",
    "created_at", "created_by", "updated_at", "updated_by", "mode", "mode_reason",
    "last_run_at", "managed_by", "sync_path", "promoted_at", "promoted_by",
    "overrides", "effective_severity", "maintenance_windows", "muted", "muted_until",
    "catch_up", "history_version", "notes", "tests_passed", "waiting", "seen",
))
#: Rule kinds a page may send back in `type`; all of them are query rules.
_QUERY_KINDS = ("query", "event", "threshold")
_ORDER = ("id", "name", "description", "severity", "status", "type", "query", "fields",
          "scope", "baseline", "learning", "entity",
          "within", "sequence", "all_of", "any_of", "window", "every", "group_by", "dedup",
          "tags", "sinks", "alert", "references", "author", "license", "origin", "tests")


def strip_view_keys(doc: Dict[str, Any]) -> Dict[str, Any]:
    """A rule document as sent to the API, without the keys that are only for display."""
    out = {key: value for key, value in doc.items() if key not in VIEW_KEYS}
    if out.get("type") in _QUERY_KINDS:
        del out["type"]
    return out


def rule_kind(rule: Rule) -> str:
    """`correlation`, `new_value` (first seen), `threshold` (the query counts with
    `stats`) or `event`."""
    if rule.is_correlation:
        return "correlation"
    if rule.is_new_value:
        return "new_value"
    stages = getattr(rule.parsed, "stages", None) or ()
    return "threshold" if any(type(stage).__name__ == "Stats" for stage in stages) else "event"


def rule_yaml(rule: Rule) -> str:
    """The rule file: the normalised document as YAML, keys in the usual order."""
    doc = rule.to_dict()
    ordered = {key: doc[key] for key in _ORDER if key in doc}
    ordered.update((key, value) for key, value in doc.items() if key not in ordered)
    return yaml.safe_dump(ordered, sort_keys=False, default_flow_style=False, width=100,
                          allow_unicode=True)


def rule_summary(rule: Rule, record: Any = None, stats: Optional[Dict[str, Any]] = None,
                 exceptions: int = 0, health: Optional[Dict[str, Any]] = None,
                 tuning: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One row of the rule list.

    record: the stored record (for who changed it and when). stats: `{"hits_7d",
    "last_fired_at", "alerts_per_day", "false_positive_share"}`. health: `{"last_error",
    "errors_24h", "last_run_at"}`. tuning: `{"effective_severity", "muted",
    "muted_until"}` (see `DetectService.tuning_of`).
    """
    body = getattr(record, "body", None) or {}
    stats = stats or {}
    health = health or {}
    tuning = tuning or {}
    plan = plan_rule(rule)
    return {
        "effective_severity": tuning.get("effective_severity") or rule.severity,
        "muted": bool(tuning.get("muted")),
        "muted_until": tuning.get("muted_until"),
        "id": rule.id, "name": rule.name, "severity": rule.severity, "status": rule.status,
        "type": rule_kind(rule),
        "source_types": list(rule.source_types),
        "tags": list(rule.tags),
        "techniques": list(rule.techniques),
        "tactics": [tactic_name(tactic) for tactic in rule.tactics],
        "hits_7d": int(stats.get("hits_7d") or 0),
        "last_fired_at": stats.get("last_fired_at"),
        "errors_24h": int(health.get("errors_24h") or 0),
        "last_error": health.get("last_error"),
        "last_run_at": health.get("last_run_at"),
        "noise": {"alerts_per_day": stats.get("alerts_per_day") or 0.0,
                  "false_positive_share": stats.get("false_positive_share") or 0.0},
        "pack_id": body.get("pack_id") or body.get("pack"),
        "exceptions_count": int(exceptions),
        "mode": plan.mode,
        "mode_reason": plan.reason,
        "managed_by": body.get("managed_by"),
        "updated_at": getattr(record, "updated_at", None),
        "updated_by": body.get("updated_by") or getattr(record, "created_by", None),
    }


def rule_view(rule: Rule, record: Any = None, stats: Optional[Dict[str, Any]] = None,
              exceptions: int = 0, health: Optional[Dict[str, Any]] = None,
              tuning: Optional[Dict[str, Any]] = None,
              version: Optional[int] = None) -> Dict[str, Any]:
    """One rule: its document, the list row, and the YAML text. `severity` and `dedup`
    are the rule's own; what tunes it from outside is in `overrides` (with
    `effective_severity`) and `maintenance_windows` (with `muted`). `history_version` is
    the number of the newest kept version."""
    out = rule.to_dict()
    out.update(rule_summary(rule, record, stats, exceptions, health, tuning))
    out["overrides"] = (tuning or {}).get("overrides")
    out["maintenance_windows"] = list((tuning or {}).get("maintenance_windows") or [])
    out["catch_up"] = (health or {}).get("catch_up")
    out["waiting"] = (health or {}).get("waiting")
    # A first-seen rule: how much it knows (`trailgrep.detect.newvalue.SeenSet.status`).
    out["seen"] = (health or {}).get("seen")
    out["history_version"] = version
    out.setdefault("description", rule.description or "")
    out.setdefault("group_by", list(rule.group_by))
    out.setdefault("sinks", list(rule.sinks))
    out["tests"] = [test_summary(test, number) for number, test in enumerate(rule.tests or [])]
    if not rule.is_correlation:
        out["window"] = format_span(rule.window)
    out["schedule"] = "every %s" % format_span(rule.every)
    out["runbook_url"] = (rule.alert or {}).get("runbook")
    out["yaml"] = rule_yaml(rule)
    body = getattr(record, "body", None) or {}
    out["created_at"] = getattr(record, "created_at", None)
    out["created_by"] = getattr(record, "created_by", None)
    out["promoted_at"] = body.get("promoted_at")
    out["promoted_by"] = body.get("promoted_by")
    return out


def test_summary(test: Any, number: int = 0) -> Dict[str, Any]:
    """An inline test as the rule page lists it. The whole test is in the rule's YAML."""
    test = test if isinstance(test, dict) else {}
    expect = test.get("expect") if isinstance(test.get("expect"), dict) else {}
    alerts = expect.get("alerts", len(expect.get("groups") or []))
    return {"name": str(test.get("name", number + 1)),
            "expect": "alert" if isinstance(alerts, int) and alerts > 0 else "no_alert",
            "expected_alerts": alerts, "expected_groups": expect.get("groups"),
            "events": len(test.get("events") or test.get("detections") or [])}


test_summary.__test__ = False  # type: ignore[attr-defined]  # not a pytest test


def is_test_summary(test: Any) -> bool:
    """True for a test in the listed form (`expect` is a word), which names a stored test."""
    return isinstance(test, dict) and isinstance(test.get("expect"), str) and "now" not in test


def exception_view(record: Any) -> Dict[str, Any]:
    body = dict(record.body)
    return {"id": record.id, "rule_id": body.get("rule_id"), "filter": body.get("filter"),
            "reason": body.get("reason"), "author": body.get("author"),
            "created_at": record.created_at, "expires_at": body.get("expires_at"),
            "enabled": body.get("enabled", True) is not False}


# --------------------------------------------------------------------------- alerts

_ENTITY_HINTS = (("user", ("user", "arn", "principal", "actor", "account", "login", "email")),
                 ("ip", ("ip", "address", "addr")),
                 ("host", ("host", "device", "instance", "computer", "node")))


def _entity_kind(field: str) -> str:
    low = field.lower()
    for kind, hints in _ENTITY_HINTS:
        if any(hint in low for hint in hints):
            return kind
    return "value"


def _sample_times(alert: Dict[str, Any]) -> List[float]:
    times = [epoch(sample.get("_time")) for sample in alert.get("samples") or []
             if isinstance(sample, dict)]
    return sorted(moment for moment in times if moment is not None)


def alert_summary(alert: Dict[str, Any]) -> Dict[str, Any]:
    """One row of the alert list."""
    group = alert.get("group") or {}
    times = _sample_times(alert)
    samples = [sample for sample in alert.get("samples") or [] if isinstance(sample, dict)]
    kind = samples[0].get("_type") if samples else None
    out = {
        "id": alert.get("id"), "detection_id": alert.get("detection_id"),
        "rule_id": alert.get("rule_id"), "rule_name": alert.get("rule_name"),
        "severity": alert.get("severity"), "status": alert.get("status"),
        "resolution": alert.get("resolution"), "verdict": alert.get("resolution"),
        "title": alert.get("title") or alert.get("rule_name"),
        "group": dict(group),
        "group_field": ", ".join(group) if group else None,
        "group_value": group_text([str(value) for value in group.values()]) if group else None,
        "source_type": kind if isinstance(kind, str) else None,
        "count": alert.get("count"),
        "first_event_at": iso(times[0]) if times else alert.get("window_start"),
        "last_event_at": iso(times[-1]) if times else alert.get("event_time"),
        "window_start": alert.get("window_start"), "window_end": alert.get("window_end"),
        "created_at": alert.get("time") or alert.get("created_at"),
        "updated_at": alert.get("updated_at"),
        "acknowledged_at": alert.get("acknowledged_at"),
        "acknowledged_by": alert.get("acknowledged_by"),
        "closed_at": alert.get("closed_at"), "closed_by": alert.get("closed_by"),
        # The first time it was closed; kept when it is reopened.
        "resolved_at": alert.get("resolved_at") or (
            alert.get("closed_at") if alert.get("status") == "closed" else None),
        "reopened_count": int(alert.get("reopened_count") or 0),
        "assignee": alert.get("assignee"),
        "tags": list(alert.get("tags") or []),
        "case_id": alert.get("case_id"),
        "entities": [{"kind": _entity_kind(field), "field": field, "value": str(value)}
                     for field, value in group.items() if value not in (None, "")],
        "notes_count": len(alert.get("notes") or []),
        # "backtest": opened from a check of past data, not when the events arrived.
        "origin": alert.get("origin") or "live",
        "opened_at": alert.get("opened_at"), "opened_by": alert.get("opened_by"),
    }
    if alert.get("partial") is True:
        # Made from a part of its window: `count` is a lower bound. The field is there
        # only then, and goes when the window was read whole and the count written.
        out["partial"] = True
    return out


def alert_view(alert: Dict[str, Any], rule: Optional[Rule] = None,
               deliveries: Iterable[Dict[str, Any]] = (),
               earlier: Iterable[Dict[str, Any]] = ()) -> Dict[str, Any]:
    """One alert with why it was raised, its sample events, notes and deliveries."""
    out = alert_summary(alert)
    group = alert.get("group") or {}
    count = alert.get("count")
    where = " for %s" % ", ".join("%s = %s" % item for item in group.items()) if group else ""
    span = None
    if alert.get("window_start") and alert.get("window_end"):
        seconds = (epoch(alert["window_end"]) or 0) - (epoch(alert["window_start"]) or 0)
        span = format_span(int(seconds)) if seconds > 0 else None
    out["why"] = {
        "rule_id": alert.get("rule_id"), "rule_name": alert.get("rule_name"),
        "query": rule.query if rule is not None and not rule.is_correlation else None,
        "window": span, "threshold": None, "count": count, "mode": alert.get("mode"),
        "text": "%s matching %s%s%s." % (
            ("At least %s" % count if alert.get("partial") is True else count)
            if count is not None else "Some",
            ("detection" if count == 1 else "detections") if alert.get("mode") == "correlation"
            else ("event" if count == 1 else "events"),
            " in %s" % span if span else "", where),
    }
    out["fields"] = list(alert.get("fields") or [])
    out["sample_events"] = list(alert.get("samples") or [])
    out["runbook_url"] = alert.get("runbook")
    out["notes"] = [dict(note, at=note.get("time")) for note in alert.get("notes") or []
                    if isinstance(note, dict)]
    out["deliveries"] = [{
        "id": record.get("id"), "sink_id": record.get("sink_id"),
        "sink_name": record.get("sink_name"), "sink_type": record.get("sink_type"),
        "status": record.get("status"), "reason": record.get("reason"),
        "error": record.get("error"), "http_status": record.get("http_status"),
        "attempts": len(record.get("attempts") or []), "at": record.get("time"),
    } for record in deliveries]
    out["earlier"] = [{"id": item.get("id"), "title": item.get("title"),
                       "status": item.get("status"), "resolution": item.get("resolution"),
                       "created_at": item.get("time") or item.get("created_at")}
                      for item in earlier]
    return out


# --------------------------------------------------------------------------- tests, backtests


def _outcome(alerts: Any) -> str:
    return "alert" if isinstance(alerts, int) and alerts > 0 else "no_alert"


def test_view(report: Any) -> Dict[str, Any]:
    """A test report: `{"passed", "failed", "tests": [...]}`."""
    tests = []
    for result in report.results:
        expected = result.expected or {}
        tests.append({
            "rule_id": result.rule_id, "name": result.name, "passed": bool(result.passed),
            "expected": _outcome(expected.get("alerts", 1 if expected.get("groups") else 0)),
            "actual": _outcome(result.alerts),
            "expected_alerts": expected.get("alerts"), "alerts": result.alerts,
            "expected_groups": expected.get("groups"), "groups": list(result.groups or []),
            "message": result.message or None,
        })
    return {"passed": report.passed, "failed": report.failed, "tests": tests}


test_view.__test__ = False  # type: ignore[attr-defined]  # not a pytest test


def backtest_view(report: Dict[str, Any], took_ms: Optional[int] = None,
                  exceptions: int = 0) -> Dict[str, Any]:
    """A backtest report, with the names the rule page reads next to the full report."""
    out = dict(report)
    out["range"] = {"start": report["start"], "end": report["end"]}
    out["would_raise"] = report["alerts"]
    out["events_scanned"] = report.get("events_read")
    out["took_ms"] = took_ms
    out["by_day"] = [{"day": "%sT00:00:00Z" % day["day"], "alerts": day["alerts"],
                      "suppressed": day["suppressed"], "partial": bool(day.get("partial"))}
                     for day in report["days"]]
    samples = []
    for detection in report["detections"]:
        times = _sample_times(detection)
        group = detection.get("group") or {}
        samples.append({
            "group_value": group_text([str(value) for value in group.values()]) if group else None,
            "group": dict(group), "count": detection.get("count"),
            "title": detection.get("title"), "window_end": detection.get("window_end"),
            "first_event_at": iso(times[0]) if times else detection.get("window_start"),
            "last_event_at": iso(times[-1]) if times else detection.get("event_time"),
        })
        if detection.get("partial") is True:
            samples[-1]["partial"] = True       # counted in a part of its window
    out["samples"] = samples
    notes = list(report.get("warnings") or [])
    if report.get("suppressed"):
        notes.append("%d more evaluation(s) matched inside the dedup period of %s and would "
                     "not have raised an alert." % (report["suppressed"], report["dedup"]))
    if exceptions:
        notes.append("%d exception(s) of this rule were applied." % exceptions)
    out["notes"] = notes
    return out
