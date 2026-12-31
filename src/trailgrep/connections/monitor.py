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

More than one check can look at a connection at the same moment: the tick of the
process that runs the connections, the tick of one that is losing or taking over that
part, and a request that pauses, resumes or rotates the connection, in any process.
Each of them sees the condition for itself, so what is decided on is the episode, and
every step of an episode is taken inside one transaction of the runtime state, which
only one of them gets:

    open    the episode is written with its detection before the detection is handed
            over. Whoever wrote it hands it over. The others find the episode.
    offer   a detection nobody took stays in the episode and is offered again, by one
            check at a time, when it was last offered `OFFER_AGAIN_SECONDS` ago.
    close   the episode is marked, the end of the condition is handed over, and then
            the episode is removed. A mark older than `OFFER_AGAIN_SECONDS` was left
            by a process that did not finish, and another check takes the step.

So one episode gives one detection and one end, also when a process stops between two
steps: what it left is taken up with the detection it wrote down, under the same id.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from . import health
from . import unlisted
from .metering import rfc3339
from .state import KEEP_HOURS, HOUR

SYSTEM_RULE_IDS = (health.QUIET, health.AUTH_FAILED, health.CREDENTIAL_EXPIRING)
#: How long a step of an episode is left to the check that took it, in seconds. It is
#: how often the tick looks at the conditions (`service.MONITOR_SECONDS`), so the tick
#: offers a detection nobody took at every check, as it always did, and a check that
#: comes in between leaves it alone.
OFFER_AGAIN_SECONDS = 60.0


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
    # Not an object whose file has not got its final name: its request is not
    # answered yet, or never was, and nothing of it is indexed.
    found["pending_objects"] = unlisted.waiting_count(svc.state, record.id, state) + len(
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


def _due(since: Any, now: float) -> bool:
    """True when a step that was taken at `since` may be taken by another check: it
    was never taken, or it was taken `OFFER_AGAIN_SECONDS` away from `now`.

    Away, and not ago: two checks at the same moment each have their own `now`, and
    the one that comes second can have the earlier one. A step that was taken a
    second after its `now` is as fresh as one taken a second before. Only a time
    far ahead, left by a clock that was wrong, is not waited for."""
    if not isinstance(since, (int, float)) or isinstance(since, bool):
        return True
    return abs(now - float(since)) >= OFFER_AGAIN_SECONDS


def _open(svc: Any, connection_id: str, rule_id: str, detection: Dict[str, Any],
          now: float) -> bool:
    """Begin an episode, with its detection in it. True for the check that began it;
    False when there is one already, begun by a check that looked at the same time."""
    opened: List[bool] = []

    def change(state: Dict[str, Any]) -> None:
        episodes = state.get("episodes")
        if not isinstance(episodes, dict):
            episodes = state["episodes"] = {}
        if rule_id not in episodes:
            episodes[rule_id] = {"since": now, "detection_id": detection["detection_id"],
                                 "delivered_to": None, "detection": detection,
                                 "offered_at": now}
            opened.append(True)
    svc.state.mutate(connection_id, change)
    return bool(opened)


def _offer_again(svc: Any, connection_id: str, rule_id: str,
                 now: float) -> Optional[Dict[str, Any]]:
    """The detection of an episode that nobody took yet, for the one check that
    offers it now. None when another check is offering it, or when it was taken."""
    found: List[Dict[str, Any]] = []

    def change(state: Dict[str, Any]) -> None:
        episode = (state.get("episodes") or {}).get(rule_id)
        if isinstance(episode, dict) and not episode.get("delivered_to") \
                and episode.get("detection") and _due(episode.get("offered_at"), now):
            episode["offered_at"] = now
            found.append(episode["detection"])
    svc.state.mutate(connection_id, change)
    return found[0] if found else None


def _offer(svc: Any, record: Any, rule_id: str, detection: Dict[str, Any],
           evaluation: Mapping[str, Any], now: float) -> Optional[str]:
    """Hand the detection of an episode over and write down who took it. Returns who
    did, or None: the detection stays in the episode and is offered again.

    The episode can end while its detection is on its way: another check found the
    condition over, or the connection was deleted. Nobody else knows of a detection
    that was not written down as taken, so its end is handed over here."""
    taken = _deliver(svc, detection, clear=False)
    if taken is None:
        return None
    there: List[bool] = []

    def change(state: Dict[str, Any]) -> None:
        episode = (state.get("episodes") or {}).get(rule_id)
        if isinstance(episode, dict) \
                and episode.get("detection_id") == detection["detection_id"]:
            episode.update(delivered_to=taken, detection=None)
            episode.pop("offered_at", None)
            there.append(True)
    svc.state.mutate(record.id, change)
    gone = svc.store.find("connections", record.id) is None
    if gone or not there:
        _deliver(svc, health.detection(rule_id, record.id, evaluation, now, resolved=True),
                 clear=True)
    if gone:
        svc.drop_gone(record.id)
    return taken


def _begin_close(svc: Any, connection_id: str, rule_id: str,
                 now: float) -> Optional[Dict[str, Any]]:
    """Mark an episode as being closed. Returns it for the one check that closes it
    now; None when there is none any more or another check is closing it."""
    found: List[Dict[str, Any]] = []

    def change(state: Dict[str, Any]) -> None:
        episode = (state.get("episodes") or {}).get(rule_id)
        if isinstance(episode, dict) and _due(episode.get("closing_at"), now):
            episode["closing_at"] = now
            found.append(dict(episode))
    svc.state.mutate(connection_id, change)
    return found[0] if found else None


def _end_close(svc: Any, connection_id: str, rule_id: str, episode: Mapping[str, Any]) -> None:
    """Remove the episode that `_begin_close` gave out, and no other."""
    def change(state: Dict[str, Any]) -> None:
        episodes = state.get("episodes") or {}
        found = episodes.get(rule_id)
        if isinstance(found, dict) and found.get("detection_id") == episode.get(
                "detection_id") and found.get("since") == episode.get("since"):
            del episodes[rule_id]
            if not episodes:
                state.pop("episodes", None)
    svc.state.mutate(connection_id, change)


def check_one(svc: Any, record: Any, now: float) -> List[Dict[str, Any]]:
    """Raise and clear the system detections of one connection. Returns what this
    check changed: `[{"rule_id", "change": "raised"|"cleared", "delivered_to"}]`.

    The episodes are looked at first without a transaction, to see which step each
    one is at. A step that changes an episode is then taken inside one (see the
    module text), where it is found out whether another check took it meanwhile."""
    found = evaluate(svc, record, now)
    conditions = found["conditions"]
    episodes: Dict[str, Any] = svc.state.get(record.id).get("episodes") or {}
    changes: List[Dict[str, Any]] = []
    for rule_id in SYSTEM_RULE_IDS:
        active = bool(conditions.get(rule_id))
        episode = episodes.get(rule_id)
        if active and episode is None:
            detection = health.detection(rule_id, record.id, found, now)
            if not _open(svc, record.id, rule_id, detection, now):
                continue  # begun by another check at this moment, which hands it over
            taken = _offer(svc, record, rule_id, detection, found, now)
            changes.append({"rule_id": rule_id, "change": "raised", "delivered_to": taken,
                            "detection": detection})
        elif active and episode is not None and not episode.get("delivered_to") \
                and episode.get("detection"):
            if not _due(episode.get("offered_at"), now):
                continue
            detection = _offer_again(svc, record.id, rule_id, now)
            if detection is not None:
                _offer(svc, record, rule_id, detection, found, now)
        elif not active and episode is not None:
            if not _due(episode.get("closing_at"), now):
                continue
            closing = _begin_close(svc, record.id, rule_id, now)
            if closing is None:
                continue  # closed, or being closed, by another check
            detection = health.detection(rule_id, record.id, found, now, resolved=True)
            taken = _deliver(svc, detection, clear=True) if closing.get("delivered_to") \
                else None
            _end_close(svc, record.id, rule_id, closing)
            changes.append({"rule_id": rule_id, "change": "cleared", "delivered_to": taken,
                            "detection": detection})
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


__all__ = ["OFFER_AGAIN_SECONDS", "SYSTEM_RULE_IDS", "check", "check_one", "clear_all",
           "evaluate", "summary", "view"]
