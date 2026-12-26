"""Health as the API shows it, and the system detections that follow from it.

`view` answers `GET /v1/connections/{id}/health`. `check` runs from the service's tick:
for every connection it looks at three conditions (quiet, credentials rejected
repeatedly, credential expiring within 14 days) and raises a system detection when one
becomes true and clears it when it stops being true. One detection per episode: while
the condition lasts nothing more is raised.

Where a detection goes. The detect service owns alerts and sinks, so it is asked first:
`detect.raise_system(detection)` and `detect.clear_system(rule_id, group)`. A detect
service without those methods, or none at all, leaves the `sysindex` service, whose
`write_detection` records the detection in the `_detections` index. An episode whose
detection could not be handed to either is retried on every check until it is.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from . import health
from .metering import rfc3339
from .state import KEEP_HOURS, HOUR

SYSTEM_RULE_IDS = (health.QUIET, health.AUTH_FAILED, health.CREDENTIAL_EXPIRING)


def evaluate(svc: Any, record: Any, now: Optional[float] = None) -> Dict[str, Any]:
    """The health of one stored connection at `now`."""
    now = svc.now() if now is None else float(now)
    rows = svc.state.hours(record.id, now - KEEP_HOURS * HOUR, now)
    return health.evaluate(record.id, record.body, svc.state.get(record.id), rows, now,
                           svc.state.delay_windows(record.id, now - health.DAY))


def summary(found: Mapping[str, Any]) -> Dict[str, Any]:
    """The part of a health evaluation that a connection carries in listings."""
    return {name: found.get(name) for name in (
        "status", "reason", "warnings", "last_event_at", "last_arrival_at", "delay",
        "lag_p50_seconds", "lag_p95_seconds", "events_1h", "events_24h", "bytes_24h",
        "bad_records_24h", "api_errors_24h", "throttled_24h")}


def view(svc: Any, record: Any, now: Optional[float] = None) -> Dict[str, Any]:
    """`GET /v1/connections/{id}/health`: the evaluation, the hourly series of the last
    seven days, the open system detections and what is waiting to be indexed."""
    now = svc.now() if now is None else float(now)
    rows = svc.state.hours(record.id, now - KEEP_HOURS * HOUR, now)
    state = svc.state.get(record.id)
    found = health.evaluate(record.id, record.body, state, rows, now,
                            svc.state.delay_windows(record.id, now - health.DAY))
    found.pop("conditions", None)
    found.pop("credential_warning", None)
    found["lag"] = {"p50_seconds": found["lag_p50_seconds"],
                    "p95_seconds": found["lag_p95_seconds"]}
    found["quiet_for_seconds"] = found["silence_seconds"]
    found["hourly"] = health.hourly_series(rows, now)
    # API errors and throttling, for connections that call a vendor or AWS.
    found["api"] = None if record.body.get("method") == "push" else {
        "errors_24h": found["api_errors_24h"], "throttled_24h": found["throttled_24h"],
        "last_error": found["errors"]["last_error"]}
    # Messages waiting on the notification queue; None without a queue or when the
    # role may not ask (sqs:GetQueueAttributes).
    found["queue_depth"] = state.get("queue_depth")
    found["gb_7d"] = round(sum(item["bytes"] for item in found["hourly"]) / 1e9, 6)
    found["events_7d"] = sum(item["events"] for item in found["hourly"])
    found["detections"] = [
        {"rule_id": rule_id, "since": rfc3339(episode.get("since")),
         "detection_id": episode.get("detection_id")}
        for rule_id, episode in sorted((state.get("episodes") or {}).items())]
    found["pending_objects"] = svc.state.pending_count(record.id) + len(
        (state.get("pending") or {}).get("keys") or [])
    found["failed_objects"] = int(state.get("failed_objects") or 0)
    found["rejected_events"] = int(state.get("rejected_total") or 0)
    found["checked_at"] = rfc3339(now)
    return found


def _deliver(svc: Any, detection: Dict[str, Any], clear: bool) -> Optional[str]:
    """Hand a detection to the detect service, or else to sysindex. Returns who took
    it, or None when nobody could."""
    services = svc.app.services
    detect = services.get("detect")
    try:
        if clear and callable(getattr(detect, "clear_system", None)):
            detect.clear_system(detection["rule_id"], detection["group"])
            return "detect"
        if not clear and callable(getattr(detect, "raise_system", None)):
            detect.raise_system(detection)
            return "detect"
        sysindex = services.get("sysindex")
        if callable(getattr(sysindex, "write_detection", None)):
            sysindex.write_detection(detection)
            return "sysindex"
    except Exception as err:  # noqa: BLE001 - retried on the next check
        svc.app.log("connections: the detection %s for %s could not be recorded: %s: %s"
                    % (detection["rule_id"], detection["group"].get("connection_id"),
                       type(err).__name__, err))
    return None


def check_one(svc: Any, record: Any, now: float) -> List[Dict[str, Any]]:
    """Raise and clear the system detections of one connection. Returns what changed:
    `[{"rule_id", "change": "raised"|"cleared", "delivered_to"}]`."""
    found = evaluate(svc, record, now)
    conditions = found["conditions"]
    state = svc.state.get(record.id)
    episodes: Dict[str, Any] = dict(state.get("episodes") or {})
    changes: List[Dict[str, Any]] = []
    dirty = False
    for rule_id in SYSTEM_RULE_IDS:
        active = bool(conditions.get(rule_id))
        episode = episodes.get(rule_id)
        if active and episode is None:
            detection = health.detection(rule_id, record.id, found, now)
            taken = _deliver(svc, detection, clear=False)
            episodes[rule_id] = {"since": now, "detection_id": detection["detection_id"],
                                 "delivered_to": taken, "detection": None if taken
                                 else detection}
            changes.append({"rule_id": rule_id, "change": "raised", "delivered_to": taken,
                            "detection": detection})
            dirty = True
        elif active and episode is not None and not episode.get("delivered_to") \
                and episode.get("detection"):
            taken = _deliver(svc, episode["detection"], clear=False)
            if taken:
                episode.update(delivered_to=taken, detection=None)
                dirty = True
        elif not active and episode is not None:
            detection = health.detection(rule_id, record.id, found, now, resolved=True)
            taken = _deliver(svc, detection, clear=True) if episode.get("delivered_to") \
                else None
            del episodes[rule_id]
            changes.append({"rule_id": rule_id, "change": "cleared", "delivered_to": taken,
                            "detection": detection})
            dirty = True
    if dirty:
        svc.state.update(record.id, episodes=episodes or None)
    return changes


def clear_all(svc: Any, record: Any, now: float, reason: str) -> None:
    """Clear every open system detection of a connection that is going away."""
    state = svc.state.get(record.id)
    found = {"name": record.body.get("name"), "source_type": record.body.get("source_type"),
             "reason": reason}
    for rule_id, episode in sorted((state.get("episodes") or {}).items()):
        if episode.get("delivered_to"):
            _deliver(svc, health.detection(rule_id, record.id, found, now, resolved=True),
                     clear=True)
    if state.get("episodes"):
        svc.state.update(record.id, episodes=None)


def check(svc: Any, now: float) -> List[Dict[str, Any]]:
    """Run `check_one` for every connection. A failure on one connection is logged and
    does not stop the others."""
    changes: List[Dict[str, Any]] = []
    for record in svc.store.list_all("connections"):
        try:
            for change in check_one(svc, record, now):
                changes.append(dict(change, connection_id=record.id))
        except Exception as err:  # noqa: BLE001
            svc.app.log("connections: the health check of %s failed: %s: %s"
                        % (record.id, type(err).__name__, err))
    return changes


__all__ = ["SYSTEM_RULE_IDS", "check", "check_one", "clear_all", "evaluate", "summary",
           "view"]
