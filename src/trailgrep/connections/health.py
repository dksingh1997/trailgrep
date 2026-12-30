"""Health of a connection: its status in words, its volumes, and when it is too quiet.

Status is one of `healthy`, `warning`, `delayed`, `quiet`, `failing`, `paused`,
`waiting`, always with a reason a person can act on.

`warning` is a connection that runs and delivers data that is wrong: files that were
given up on, events without a readable time, events that could not be normalized, or
JSON documents that arrive wrapped as text (`trailgrep.connections.quality`). It never
hides a connection that is paused, failing, quiet or delayed: those come first, and the
sentences about the data are then in `warnings`.

Delay is how long after data became available Trailgrep indexed it, measured for
live-tailed data only (`trailgrep.connections.delay`). The age of the events is not part
of it: a backfill, a replay of old files or a seeded demo does not make a source late.
A connection is `delayed` for that reason only when two measured windows in a row are
above what is normal for the source.

Quiet-source detection. Each connection has an expected cadence. It is learned from the
hourly history of arrivals (up to four weeks) unless the connection carries an override:

- The cadence is the typical gap between arrivals while the source is active: the
  weighted median of the gaps inside active hours and between them.
- A silence is expected when the source was just as silent at the same point of an
  earlier cycle. With at least a week of history the earlier cycles are the same hour
  of the previous weeks (so nights and weekends are both learned); before that they
  are the same hour of the previous days. One odd cycle (an outage last week) does not
  set the rule: with three or more cycles the middle one is used.
- The source is quiet once the silence is longer than both the cadence with its margin
  and the learned silence at this point of the cycle with an hour of slack.
- With an override (`expected_cadence`, for example `15m`) the rule is simply "quiet
  after that long without an event".
- In the first day after the first event nothing is called quiet: there is no cycle to
  compare with yet.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from . import delay as delays_of
from . import quality
from .metering import rfc3339
from .state import HOUR, hour_of

DAY = 24 * HOUR
WEEK = 7 * DAY
MIN_QUIET_SECONDS = 15 * 60      # never quiet before this much silence
MAX_MARGIN_SECONDS = 6 * HOUR    # the margin added to a long cadence stops growing here
SEASON_SLACK_SECONDS = HOUR      # a cycle may start this much later than last time
AUTH_FAILURES_TO_FAIL = 3        # consecutive rejected credentials before `failing`
ERRORS_TO_FAIL = 3               # consecutive failed runs of any kind before `failing`
EXPIRY_WARNING_DAYS = 14
QUIET = "system.source.quiet"
AUTH_FAILED = "system.source.auth-failed"
CREDENTIAL_EXPIRING = "system.source.credential-expiring"
SYSTEM_RULES = {
    QUIET: ("Source went quiet", "medium"),
    AUTH_FAILED: ("Source credentials rejected", "high"),
    CREDENTIAL_EXPIRING: ("Source credential expires soon", "low"),
}


def human_duration(seconds: float) -> str:
    """`13200` is `3 hours 40 minutes`; the two largest units, without zero parts."""
    seconds = int(max(0, round(seconds)))
    if seconds < 60:
        return "%d second%s" % (seconds, "" if seconds == 1 else "s")
    parts = []
    for size, name in ((DAY, "day"), (HOUR, "hour"), (60, "minute")):
        count, seconds = divmod(seconds, size)
        if count:
            parts.append("%d %s%s" % (count, name, "" if count == 1 else "s"))
    return " ".join(parts[:2])


def parse_cadence(value: Any) -> Optional[float]:
    """Seconds of an `expected_cadence` such as `15m` or `2h`; None when unset."""
    if not isinstance(value, str) or len(value) < 2 or not value[:-1].isdigit():
        return None
    unit = {"s": 1, "m": 60, "h": HOUR, "d": DAY}.get(value[-1])
    return float(int(value[:-1]) * unit) if unit and int(value[:-1]) > 0 else None


def learned_cadence(rows: List[Mapping[str, Any]], now: float) -> Optional[float]:
    """The typical seconds between arrivals while the source is active, or None when
    there are fewer than two arrivals to learn from."""
    gaps: List[Tuple[float, int]] = []  # (gap in seconds, how many such gaps)
    previous: Optional[int] = None
    for row in rows:
        count = int(row.get("arrivals") or 0)
        if count <= 0:
            continue
        hour = int(row["hour"])
        span = float(HOUR)
        if hour == hour_of(now):
            span = max(1.0, now - hour * HOUR)  # the running hour is not over yet
        if count >= 2:
            gaps.append((span / count, count - 1))
        if previous is not None:
            between = (hour - previous) * HOUR if hour - previous > 1 else span / count
            gaps.append((float(between), 1))
        previous = hour
    total = sum(weight for _gap, weight in gaps)
    if not total:
        return None
    seen = 0
    for gap, weight in sorted(gaps):
        seen += weight
        if seen * 2 >= total:
            return gap
    return gaps[-1][0]


def _gap_at(moment: float, active: List[int], first_arrival: float) -> float:
    """How long the source may have been silent at `moment`, from the hourly history.

    The history knows the hour of an arrival, not its minute, so the longest silence
    that fits is used: a source whose last event of the day comes at ten past the hour
    must not look quiet the next evening."""
    hour = hour_of(moment)
    latest: Optional[int] = None
    for candidate in active:  # sorted ascending
        if candidate > hour:
            break
        latest = candidate
    if latest is None:
        return max(0.0, moment - first_arrival)
    if latest == hour:
        return 0.0
    return max(0.0, moment - latest * HOUR)


def seasonal_silence(rows: List[Mapping[str, Any]], first_arrival: float,
                     now: float) -> Optional[float]:
    """The silence that is normal at this point of the daily or weekly cycle, or None
    while there is no earlier cycle to compare with."""
    active = sorted(int(row["hour"]) for row in rows if int(row.get("arrivals") or 0) > 0)
    reference = now - SEASON_SLACK_SECONDS
    weekly = [reference - WEEK * k for k in range(1, 5)
              if reference - WEEK * k >= first_arrival]
    moments = weekly or [reference - DAY * k for k in range(1, 7)
                         if reference - DAY * k >= first_arrival]
    if not moments:
        return None
    gaps = sorted(_gap_at(moment, active, first_arrival) for moment in moments)
    return gaps[-1] if len(gaps) <= 2 else gaps[len(gaps) // 2]


def quiet_rule(expected_cadence: Any, rows: List[Mapping[str, Any]],
               first_arrival: Optional[float], now: float) -> Dict[str, Any]:
    """The cadence and how long a silence may last right now.

    Returns `source` (`override`, `learned` or `learning`), `cadence_seconds` and
    `quiet_after_seconds` (None while learning).
    """
    override = parse_cadence(expected_cadence)
    cadence = learned_cadence(rows, now)
    if override is not None:
        return {"source": "override", "cadence_seconds": override,
                "quiet_after_seconds": override}
    if first_arrival is None or cadence is None:
        return {"source": "learning", "cadence_seconds": cadence, "quiet_after_seconds": None}
    seasonal = seasonal_silence(rows, first_arrival, now)
    if seasonal is None:
        return {"source": "learning", "cadence_seconds": cadence, "quiet_after_seconds": None}
    margin = min(max(4 * cadence, MIN_QUIET_SECONDS), MAX_MARGIN_SECONDS)
    allowed = max(cadence + margin, seasonal + SEASON_SLACK_SECONDS + MIN_QUIET_SECONDS)
    return {"source": "learned", "cadence_seconds": cadence, "quiet_after_seconds": allowed}


def _sum(rows: List[Mapping[str, Any]], name: str, since: float) -> int:
    return sum(int(row.get(name) or 0) for row in rows if int(row["hour"]) >= hour_of(since))


def _waiting_reason(method: str, body: Mapping[str, Any], state: Mapping[str, Any]) -> str:
    if state.get("first_received_at") and not state.get("events_total"):
        return "The first events were received and are being indexed."
    if state.get("events_total"):
        return ("%d events were loaded by a backfill. Waiting for the first new event."
                % (int(state["events_total"]),))
    if method == "push":
        return ("Waiting for the first event. Send one with the sender settings shown for "
                "this connection.")
    if method == "s3":
        where = (body.get("config") or {}).get("prefix") or "the bucket"
        if not state.get("warm_started"):
            # Before the first run: the newest file of the last day is read first.
            return ("Starting. Within a minute Trailgrep reads the newest file under %s, when "
                    "one was written in the last 24 hours. Older files are read by a "
                    "backfill." % (where,))
        skipped = state.get("skipped_file")
        if isinstance(skipped, dict) and skipped.get("key"):
            # Files do arrive; their names are why none is read (see `Worker._run_s3`).
            return ("Waiting for the first new file under %s that is named like the files "
                    "of this source type. New files arrive there and are skipped because "
                    "of their names; the newest was %s, seen at %s. Set `key_regex` to "
                    "the pattern of your file names, or correct the prefix."
                    % (where, skipped["key"], skipped.get("at") or "an unknown time"))
        return ("Waiting for the first new file under %s. Files that were already there "
                "are read by a backfill." % (where,))
    if method == "stream":
        return "Waiting for the first record on the stream."
    return "Waiting for the first event from the vendor's API."


def evaluate(connection_id: str, body: Mapping[str, Any], state: Mapping[str, Any],
             rows: List[Mapping[str, Any]], now: float,
             delays: Optional[List[Mapping[str, Any]]] = None) -> Dict[str, Any]:
    """The health of one connection.

    body: the stored connection. state: its runtime state. rows: its hourly history
    (`RuntimeState.hours`), oldest first. delays: its delay windows of the last day
    (`RuntimeState.delay_windows`), oldest first; without them no delay is reported.
    """
    method = str(body.get("method") or "")
    last_arrival = state.get("last_arrival_at")
    first_arrival = state.get("first_arrival_at")
    rule = quiet_rule(body.get("expected_cadence"), rows, first_arrival, now)
    last_error = state.get("last_error") or None
    streak = int(state.get("consecutive_errors") or 0)
    auth_failures = int(state.get("auth_failures") or 0)
    expected_delay = delays_of.expected_seconds(str(body.get("source_type") or ""), method)
    measured = delays_of.figure(delays or [], now, expected_delay)
    delay_p50, delay_p95 = delays_of.day(delays or [], now)
    silence = now - last_arrival if last_arrival is not None else None
    quiet = (silence is not None and rule["quiet_after_seconds"] is not None
             and silence > rule["quiet_after_seconds"])

    expires_at = body.get("credential_expires_at")
    expires_epoch = _epoch(expires_at)
    days_left = None
    expiring = False
    if expires_epoch is not None:
        days_left = int((expires_epoch - now) // DAY)
        expiring = expires_epoch - now <= EXPIRY_WARNING_DAYS * DAY

    warnings: List[str] = []
    if expiring:
        if expires_epoch <= now:
            warnings.append("The credential expired on %s. Rotate it now."
                            % (rfc3339(expires_epoch),))
        else:
            warnings.append("The credential expires in %s (on %s). Rotate it before then."
                            % (human_duration(expires_epoch - now), rfc3339(expires_epoch)))
    credential_warning = warnings[0] if warnings else None
    # What is wrong with the data itself, the most important first.
    problems = quality.problems(body, state, rows, now)

    if body.get("status") == "paused":
        status, reason = "paused", "Paused. Nothing is collected until you resume it."
    elif auth_failures >= AUTH_FAILURES_TO_FAIL:
        status = "failing"
        reason = ("The credentials were rejected %d times in a row. %s"
                  % (auth_failures, (last_error or {}).get("fix")
                     or "Rotate the credentials for this connection."))
    elif streak >= ERRORS_TO_FAIL and last_error:
        status = "failing"
        reason = "%s This has failed %d times in a row. %s" % (
            str(last_error.get("message") or "The last run failed.").rstrip(".") + ".",
            streak, last_error.get("fix") or "Check the connection's settings.")
    elif last_arrival is None and not problems:
        status, reason = "waiting", _waiting_reason(method, body, state)
    elif quiet:
        status = "quiet"
        usual = rule["cadence_seconds"]
        reason = "No events for %s; this source usually sends one every %s" % (
            human_duration(silence), human_duration(usual)) if usual else \
            "No events for %s" % (human_duration(silence),)
    elif state.get("throttled_until") and state["throttled_until"] > now:
        status = "delayed"
        reason = ("The vendor is rate limiting this connection. Collection continues in %s."
                  % (human_duration(state["throttled_until"] - now),))
    elif streak and last_error:
        status = "delayed"
        reason = "%s Trailgrep is retrying." % (
            str(last_error.get("message") or "The last run failed.").rstrip(".") + ".",)
    elif measured is not None and measured["sustained"]:
        status = "delayed"
        reason = ("New data is indexed about %s after it became available (95th "
                  "percentile of the newest 15 minutes with data, and of the 15 minutes "
                  "measured before them). Up to %s is normal for this source."
                  % (human_duration(measured["p95"]), human_duration(expected_delay)))
    elif problems:
        status, reason = "warning", problems[0]["text"]
    else:
        status, reason = "healthy", "Events arriving as expected"
    # The sentence that became the reason is not said twice.
    warnings.extend(item["text"] for item in problems[1 if status == "warning" else 0:])
    from . import unlisted    # here: it is loaded with the runner, after this module
    taken = unlisted.sentence(state, now)
    if taken:
        warnings.append(taken)

    return {
        "connection_id": connection_id,
        "name": body.get("name"),
        "source_type": body.get("source_type"),
        "method": method,
        "status": status,
        "reason": reason,
        "warnings": warnings,
        "waiting_for_first_event": not (state.get("events_total")
                                        or state.get("first_received_at")),
        "first_event_at": rfc3339(first_arrival),
        "last_event_at": rfc3339(state.get("last_event_time")),
        "last_arrival_at": rfc3339(last_arrival),
        # How long after data became available it was indexed; None when no
        # live-tailed data was measured (only a backfill, a replay or a seed so far).
        "delay": measured,
        # The same measure over the last 24 hours, under the names clients knew before.
        "lag_p50_seconds": delay_p50,
        "lag_p95_seconds": delay_p95,
        "events_1h": _sum(rows, "events", now - HOUR),
        "events_24h": _sum(rows, "events", now - DAY),
        "bytes_24h": _sum(rows, "bytes", now - DAY),
        "bad_records_24h": _sum(rows, "bad_records", now - DAY),
        # What is wrong with the data, and the counts and limits behind it.
        "quality": dict(quality.figures(rows, now), problems=problems,
                        share_threshold=quality.SHARE, min_events=quality.MIN_EVENTS),
        "api_errors_24h": _sum(rows, "api_errors", now - DAY),
        "throttled_24h": _sum(rows, "throttled", now - DAY),
        "events_total": int(state.get("events_total") or 0),
        "bytes_total": int(state.get("bytes_total") or 0),
        "expected_cadence": body.get("expected_cadence"),
        "expected_cadence_seconds": rule["cadence_seconds"],
        "expected_cadence_source": rule["source"],
        "quiet_after_seconds": rule["quiet_after_seconds"],
        "silence_seconds": silence,
        "errors": {"consecutive": streak, "auth_failures": auth_failures,
                   "last_error": last_error},
        "credential": {"expires_at": expires_at, "days_left": days_left,
                       "expiring": expiring},
        # For the detection about the credential; `warnings` also holds other sentences.
        "credential_warning": credential_warning,
        "conditions": {QUIET: status == "quiet",
                       AUTH_FAILED: auth_failures >= AUTH_FAILURES_TO_FAIL
                       and body.get("status") != "paused",
                       CREDENTIAL_EXPIRING: expiring},
    }


def hourly_series(rows: List[Mapping[str, Any]], now: float, hours: int = 7 * 24
                  ) -> List[Dict[str, Any]]:
    """Events and GB per hour for the last `hours` hours, oldest first, with zeros for
    hours in which nothing arrived."""
    by_hour = {int(row["hour"]): row for row in rows}
    last = hour_of(now)
    series = []
    for hour in range(last - hours + 1, last + 1):
        row = by_hour.get(hour) or {}
        size = int(row.get("bytes") or 0)
        series.append({"hour": rfc3339(hour * HOUR), "t": rfc3339(hour * HOUR),
                       "events": int(row.get("events") or 0),
                       "bytes": size, "gb": round(size / 1e9, 6),
                       "bad_records": int(row.get("bad_records") or 0),
                       "api_errors": int(row.get("api_errors") or 0),
                       "throttled": int(row.get("throttled") or 0)})
    return series


def detection(rule_id: str, connection_id: str, evaluation: Mapping[str, Any],
              now: float, resolved: bool = False) -> Dict[str, Any]:
    """The system detection for a condition that just became true (or, with
    `resolved`, just stopped being true), in the shape of `docs/spec/detections.md`,
    section 3. Its id is fixed by the rule, the connection and the second it was
    raised, so writing it twice records it once."""
    title, severity = SYSTEM_RULES[rule_id]
    name = evaluation.get("name") or connection_id
    if resolved:
        text = "%s: recovered. %s" % (name, evaluation.get("reason"))
    elif rule_id == QUIET:
        text = "%s: %s" % (name, evaluation.get("reason"))
    elif rule_id == AUTH_FAILED:
        text = "%s: %s" % (name, evaluation.get("reason"))
    else:
        text = "%s: %s" % (name, evaluation.get("credential_warning")
                           or "The credential expires within 14 days.")
    return {
        "_time": rfc3339(now), "_type": "trailgrep:detection",
        "detection_id": "sys-%s-%s-%d%s" % (rule_id, connection_id, int(now),
                                            "-resolved" if resolved else ""),
        "rule_id": rule_id, "rule_name": title, "severity": "info" if resolved else severity,
        "status": "resolved" if resolved else "active",
        "window_start": rfc3339(now), "window_end": rfc3339(now),
        "tags": ["system", "system.source"],
        "group": {"connection_id": connection_id},
        "count": 1, "title": text, "mode": "system",
        "fields": [{"label": "Connection", "value": name},
                   {"label": "Source type", "value": evaluation.get("source_type")},
                   {"label": "Last event", "value": evaluation.get("last_arrival_at")}],
        "samples": [],
    }


def _epoch(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str) and value.strip():
        from trailgrep.core import TimeError, parse_rfc3339
        try:
            return parse_rfc3339(value).timestamp()
        except TimeError:
            return None
    return None


__all__ = ["AUTH_FAILED", "CREDENTIAL_EXPIRING", "QUIET", "SYSTEM_RULES", "detection",
           "evaluate", "hourly_series", "human_duration", "learned_cadence",
           "parse_cadence", "quiet_rule", "seasonal_silence"]
