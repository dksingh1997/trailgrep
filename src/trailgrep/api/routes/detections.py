"""Detection rules, alerts and sinks.

    GET    /v1/rules?status=&severity=&tag=&type=&q=      list, with hits and noise per rule
    POST   /v1/rules                                      create (JSON, YAML or {"yaml": text})
    GET    /v1/rules/{id}                                 the rule, its YAML and its health
    PUT    /v1/rules/{id}                                 replace
    DELETE /v1/rules/{id}
    POST   /v1/rules/validate                             check a rule without saving it
    POST   /v1/rules/test                                 run a rule's inline tests
    POST   /v1/rules/sync?dry_run=&prune=                 a zip or tarball of a rules repository
    GET    /v1/rules/coverage                             ATT&CK matrix and gaps
    GET    /v1/rules/noise?start=&end=                    alerts per rule, false-positive rate
    GET    /v1/rules/health?noisy=                        run state, noise, mutes and catch-up per rule
    POST   /v1/rules/{id}/promote                         staging -> active (tests must pass)
    POST   /v1/rules/{id}/backtest                        {"start", "end"} or {"days": 7}, {"step": "15m"}
    POST   /v1/rules/backtest                             many rules over one range; see trailgrep.detect.hunt
    GET    /v1/rules/backtest                             the checks that are kept, newest first
    GET    /v1/rules/backtest/{id}                        one check: progress, then the result
    DELETE /v1/rules/backtest/{id}                        stop a running check
    GET    /v1/rules/{id}/exceptions
    POST   /v1/rules/{id}/exceptions                      {"filter", "reason", "expires_at"?}
    DELETE /v1/rules/{id}/exceptions/{eid}
    GET    /v1/rules/{id}/versions                        every kept version, newest first
    GET    /v1/rules/{id}/versions/{n}                    one version with its document and YAML
    POST   /v1/rules/{id}/revert                          {"version": n}; the status is kept
    GET    /v1/rules/{id}/overrides
    PUT    /v1/rules/{id}/overrides                       {"severity"?, "dedup"?}; null or {} removes
    GET    /v1/rules/{id}/maintenance-windows?ended=      the rule's own and its pack's
    POST   /v1/rules/{id}/maintenance-windows             {"start"?, "end" or "duration", "reason"}
    DELETE /v1/rules/{id}/maintenance-windows/{wid}
    GET    /v1/alerts?status=&severity=&rule_id=&assignee=&tag=&start=&end=
    PATCH  /v1/alerts                                     {"ids": [...], "status": ...} in bulk
    GET    /v1/alerts/{id}
    PATCH  /v1/alerts/{id}                                status, assignee, note, verdict, case_id
    GET    /v1/sinks, POST /v1/sinks, GET/PUT/DELETE /v1/sinks/{id}
    POST   /v1/sinks/{id}/test                            send a marked test alert
    GET    /v1/sink-types                                 every destination type and its form
    POST   /v1/sinks/preview                              what a destination would send; sends nothing

Who may do what (docs/spec/product.md, sections 6 and 7): `rules:write` creates and
changes rules, but only a caller with `rules:promote` can make a rule active, pause an
active rule or delete a rule that is not in staging. Without it a new rule is saved as
staging, and changing what an active rule detects sends it back to staging; the answer
says so in `notes`. Sync needs `rules:promote`, because it can do all of that at once.
A revert is a change like any other and follows the same rules. Muting an active rule
with a maintenance window, ending such a window, overriding the severity or dedup of an
active rule, and adding an exception to an active rule silence or re-route alerts, so
they need `rules:promote` too; for a rule in staging or paused, `rules:write` is enough.
Removing an exception only ever makes a rule alert on more: `rules:write`.

Nothing here returns alerts, sample events or text made from events except through
`trailgrep.server.visibility.Visibility`: the alert routes, and the backtest of a
correlation rule, which reads stored detections.
"""

import base64
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from trailgrep.api import ApiError, Response
from trailgrep.core.timeutil import TimeError, parse_time

MAX_RULES_PAGE = 1000


def register(router: Any) -> None:
    read, write, promote = "rules:read", "rules:write", "rules:promote"
    router.get("/v1/rules", list_rules, permission=read)
    router.post("/v1/rules", create_rule, permission=write, audit="rule.create")
    router.post("/v1/rules/validate", validate_rule, permission=(read, write))
    router.post("/v1/rules/test", test_rule, permission=write)
    router.post("/v1/rules/sync", sync_rules, permission=promote, audit="rule.sync")
    router.get("/v1/rules/coverage", get_coverage, permission=read)
    router.get("/v1/rules/noise", get_noise, permission=read)
    router.get("/v1/rules/health", get_rule_health, permission=read)
    router.get("/v1/rules/{id}", get_rule, permission=read)
    router.put("/v1/rules/{id}", update_rule, permission=write, audit="rule.update")
    router.delete("/v1/rules/{id}", delete_rule, permission=write, audit="rule.delete")
    router.post("/v1/rules/{id}/promote", promote_rule, permission=promote,
                audit="rule.promote")
    router.post("/v1/rules/{id}/backtest", backtest_rule, permission=write)
    router.post("/v1/rules/backtest", backtest_rules, permission=write,
                audit="rule.backtest_all")
    router.get("/v1/rules/backtest", list_backtest_jobs, permission=write)
    router.get("/v1/rules/backtest/{id}", get_backtest_job, permission=write)
    router.delete("/v1/rules/backtest/{id}", cancel_backtest_job, permission=write,
                  audit="rule.backtest_cancel")
    router.get("/v1/rules/{id}/exceptions", list_exceptions, permission=read)
    router.post("/v1/rules/{id}/exceptions", create_exception, permission=write,
                audit="rule_exception.create")
    router.delete("/v1/rules/{id}/exceptions/{eid}", delete_exception, permission=write,
                  audit="rule_exception.delete")
    router.get("/v1/rules/{id}/versions", list_versions, permission=read)
    router.get("/v1/rules/{id}/versions/{n}", get_version, permission=read)
    router.post("/v1/rules/{id}/revert", revert_rule, permission=write, audit="rule.revert")
    router.get("/v1/rules/{id}/overrides", get_overrides, permission=read)
    router.put("/v1/rules/{id}/overrides", put_overrides, permission=write,
               audit="rule.override")
    router.get("/v1/rules/{id}/maintenance-windows", list_windows, permission=read)
    router.post("/v1/rules/{id}/maintenance-windows", create_window, permission=write,
                audit="rule.mute")
    router.delete("/v1/rules/{id}/maintenance-windows/{wid}", delete_window,
                  permission=write, audit="rule.unmute")
    router.get("/v1/alerts", list_alerts, permission="alerts:read")
    router.get("/v1/alerts/metrics", alert_metrics, permission="alerts:read")
    router.get("/v1/alerts/sla", get_alert_sla, permission="alerts:read")
    router.put("/v1/alerts/sla", put_alert_sla, permission="settings:write",
               audit="alert_sla.update")
    router.patch("/v1/alerts", update_alerts, permission="alerts:write",
                 audit="alert.bulk_update")
    router.get("/v1/alerts/{id}", get_alert, permission="alerts:read")
    router.patch("/v1/alerts/{id}", update_alert, permission="alerts:write",
                 audit="alert.update")
    router.get("/v1/sink-types", list_sink_types, permission="sinks:read")
    router.post("/v1/sinks/preview", preview_sink, permission=("sinks:read", "rules:write"))
    router.get("/v1/sinks", list_sinks, permission="sinks:read")
    router.post("/v1/sinks", create_sink, permission="sinks:write", audit="sink.create")
    router.get("/v1/sinks/{id}", get_sink, permission="sinks:read")
    router.put("/v1/sinks/{id}", update_sink, permission="sinks:write", audit="sink.update")
    router.delete("/v1/sinks/{id}", delete_sink, permission="sinks:write", audit="sink.delete")
    router.post("/v1/sinks/{id}/test", test_sink, permission="sinks:write", audit="sink.test")


# --------------------------------------------------------------------------- helpers


def _detect(app: Any) -> Any:
    return app.service("detect")


def _can_promote(request: Any) -> bool:
    return bool(request.access.allowed("rules:promote"))


def _moment(app: Any, value: Any, name: str) -> Optional[float]:
    """Epoch seconds from RFC 3339, an epoch number or a relative form such as `-7d`."""
    if value in (None, ""):
        return None
    try:
        now = datetime.fromtimestamp(app.now(), timezone.utc)
        return parse_time(value, now).timestamp()
    except (TimeError, ValueError, OverflowError):
        raise ApiError.bad_request("`%s` must be a time such as 2026-12-20T10:00:00Z or -7d."
                                   % name, field=name)


def _no_alert(alert: Any) -> None:
    """What `_counted` gives for a caller who may not read alerts: none is theirs."""
    return None


def _counted(request: Any) -> Any:
    """What a count of alerts made for this caller counts: None for a caller who sees
    every alert as stored (every alert), else `Visibility.alert`, which gives an alert
    only when the caller may see it. The numbers a rule carries (the rule list, a rule's
    page, the noise and health reports) are counts of alerts, and so never say more
    than the caller's alert list does. That list is refused to a caller without
    `alerts:read`, so for them no alert is counted: every rule reads as one whose
    alerts are all hidden, which is one that has not fired."""
    if not request.access.allowed("alerts:read"):
        return _no_alert
    view = _view(request)
    return None if view.as_stored else view.alert


def _rule_page(request: Any, service: Any, rule: Any, record: Any,
               notes: Optional[List[str]] = None) -> Any:
    from trailgrep.detect.views import rule_view
    history = service.rulebook.history
    versions = history.state.versions(rule.id) if history is not None else []
    view = rule_view(rule, record,
                     service.alert_stats(visible=_counted(request)).get(rule.id),
                     len(service.rulebook.exceptions(rule.id)),
                     service.health_of(rule.id, view=_view(request)),
                     service.tuning_of(rule), versions[0]["version"] if versions else None)
    if notes:
        view["notes"] = notes
    return view


def _audit(app: Any, request: Any, action: str, rule_id: str, detail: Dict[str, Any],
           kind: str = "rules") -> None:
    """One audit event for a change that is not a write to the metadata store (the
    store audits its own). It replaces the automatic record of the route."""
    app.audit(request, action, {"kind": kind, "id": rule_id}, detail)


def _offset(request: Any) -> int:
    cursor = request.str_query("cursor")
    if not cursor:
        return 0
    if not cursor.startswith("o") or not cursor[1:].isdigit():
        raise ApiError.bad_request("The cursor is not valid; start again without it.",
                                   field="cursor")
    return int(cursor[1:])


# --------------------------------------------------------------------------- rules


def list_rules(app: Any, request: Any) -> Any:
    from trailgrep.detect.views import rule_summary
    service = _detect(app)
    statuses, severities = request.list_query("status"), request.list_query("severity")
    kinds, tags = request.list_query("type"), request.list_query("tag")
    text = (request.str_query("q") or "").lower()
    stats = service.alert_stats(visible=_counted(request))
    view = _view(request)
    counts: Dict[str, int] = {}
    for record in service.rulebook.exceptions():
        rule_id = record.body.get("rule_id")
        counts[rule_id] = counts.get(rule_id, 0) + 1
    loaded, problems = service.rulebook.load()
    items = []
    now = app.now()
    for rule, record in loaded:
        row = rule_summary(rule, record, stats.get(rule.id), counts.get(rule.id, 0),
                           service.health_of(rule.id, view=view),
                           service.tuning_summary(rule, now))
        if statuses and rule.status not in statuses or severities and rule.severity not in severities:
            continue
        if kinds and row["type"] not in kinds or tags and not set(tags) <= set(rule.tags):
            continue
        if text and text not in rule.id.lower() and text not in rule.name.lower():
            continue
        items.append(row)
    items.sort(key=lambda row: (row["name"].lower(), row["id"]))
    limit = request.int_query("limit", MAX_RULES_PAGE, minimum=1, maximum=MAX_RULES_PAGE)
    offset = _offset(request)
    page = items[offset:offset + limit]
    return {"items": page, "total": len(items),
            "next": "o%d" % (offset + limit) if offset + limit < len(items) else None,
            "broken": [{"id": name, "error": why} for name, why in sorted(problems.items())]}


def create_rule(app: Any, request: Any) -> Any:
    service = _detect(app)
    rule, record, notes = service.rulebook.create(request.json(), request.principal,
                                                  _can_promote(request))
    return Response.created(_rule_page(request, service, rule, record, notes),
                            "/v1/rules/%s" % rule.id)


def get_rule(app: Any, request: Any) -> Any:
    service = _detect(app)
    rule, record = service.rulebook.get(request.params["id"])
    return _rule_page(request, service, rule, record)


def update_rule(app: Any, request: Any) -> Any:
    service = _detect(app)
    rule, record, notes = service.rulebook.update(request.params["id"], request.json(),
                                                  request.principal, _can_promote(request))
    return _rule_page(request, service, rule, record, notes)


def delete_rule(app: Any, request: Any) -> Any:
    rule_id = request.params["id"]
    _detect(app).rulebook.delete(rule_id, request.principal, _can_promote(request))
    return {"deleted": True, "id": rule_id}


def validate_rule(app: Any, request: Any) -> Any:
    """Always answers 200: `valid` says whether the rule would be accepted."""
    return _detect(app).rulebook.check(request.json())


def test_rule(app: Any, request: Any) -> Any:
    """Run the inline tests of the rule in the body, or of a stored rule: `{"id": ...}`."""
    from trailgrep.detect.views import test_view
    book = _detect(app).rulebook
    body = request.json()
    if isinstance(body, dict) and set(body) == {"id"}:
        rule, _ = book.get(str(body["id"]))
    else:
        rule = book.parse(body)
    return test_view(book.run_tests(rule))


def promote_rule(app: Any, request: Any) -> Any:
    service = _detect(app)
    rule, record, report = service.rulebook.promote(request.params["id"], request.principal)
    view = _rule_page(request, service, rule, record)
    view["tests_passed"] = report.passed if report is not None else None
    return view


def get_coverage(app: Any, request: Any) -> Any:
    return _detect(app).coverage()


def get_noise(app: Any, request: Any) -> Any:
    return _detect(app).noise(_moment(app, request.str_query("start"), "start"),
                              _moment(app, request.str_query("end"), "end"),
                              request.int_query("limit", 100, minimum=1, maximum=1000),
                              visible=_counted(request))


def get_rule_health(app: Any, request: Any) -> Any:
    """One row per rule that is evaluated: when it last ran and failed, how noisy it is
    (alerts per day and the share judged or closed as false positives, over 7 days),
    whether it is muted, and what its last catch-up did. Rules with problems come first,
    then noisy ones. `?noisy=true` keeps the noisy rules only. The alerts counted are the
    ones the caller may see."""
    rows = _detect(app).rule_health(visible=_counted(request), view=_view(request))
    if request.bool_query("noisy"):
        rows = [row for row in rows if row.get("noisy")]
    rows.sort(key=lambda row: (not row.get("last_error"), not row.get("noisy"),
                               -float(row.get("alerts_per_day") or 0.0),
                               str(row.get("name") or ""), str(row.get("rule_id") or "")))
    limit = request.int_query("limit", MAX_RULES_PAGE, minimum=1, maximum=MAX_RULES_PAGE)
    offset = _offset(request)
    counts = {"errors": sum(1 for row in rows if row.get("last_error")),
              "noisy": sum(1 for row in rows if row.get("noisy")),
              "muted": sum(1 for row in rows if row.get("muted")),
              "never_fired": sum(1 for row in rows if row.get("never_fired")),
              "catching_up": sum(1 for row in rows
                                 if (row.get("catch_up") or {}).get("pending")),
              "waiting": sum(1 for row in rows if row.get("waiting"))}
    return {"items": rows[offset:offset + limit], "total": len(rows), "counts": counts,
            "next": "o%d" % (offset + limit) if offset + limit < len(rows) else None}


class _VisibleDetections(object):
    """The stored detections a caller may see in full, for the backtest of a correlation
    rule: its result is made from the titles and groups of member detections, so a
    detection the caller's data scope hides, or shows only in part, is left out."""

    def __init__(self, store: Any, view: Any) -> None:
        self._store = store
        self._view = view

    def list_detections(self, **options: Any) -> List[Dict[str, Any]]:
        out = []
        for found in self._store.list_detections(**options):
            shown = self._view.alert(found)
            if shown is not None and not shown.get("redacted"):
                out.append(found)
        return out


def backtest_rule(app: Any, request: Any) -> Any:
    """Run the stored rule, or the unsaved edit sent as `rule`, over a past range. The
    events are read as the caller, so a data scope applies; a correlation rule reads the
    stored detections the caller may see. `step` (a duration such as `15m`, or seconds)
    evaluates that often instead of every `every` of the rule."""
    from trailgrep.detect.backtesting import BacktestError
    from trailgrep.detect.views import backtest_view
    from trailgrep.query import format_query
    service = _detect(app)
    body = request.json_object(required=False)
    rule_id = request.params["id"]
    if body.get("rule") is not None:
        raw = body["rule"]
        rule = service.rulebook.parse(dict(raw, id=rule_id) if isinstance(raw, dict) else raw)
    else:
        rule, _ = service.rulebook.get(rule_id)
    span = body.get("range") if isinstance(body.get("range"), dict) else body
    end = _moment(app, span.get("end"), "end") or app.now()
    start = _moment(app, span.get("start"), "start")
    if start is None:
        days = body.get("days", 7)
        if isinstance(days, bool) or not isinstance(days, (int, float)) or days <= 0:
            raise ApiError.bad_request("`days` must be a number above zero.", field="days")
        start = end - float(days) * 86400

    def run(query: Any, low: float, high: float, limit: int, after: Any = None) -> Any:
        # `after`: the cursor of an earlier result, to read a window on that holds
        # more matching events than one query returns (`query_max_limit`).
        on = {} if after is None else {"after": after}
        return app.query(request, format_query(query), low, high, limit=limit,
                         max_scan=2000000, source=getattr(request, "source", "api"), **on)

    options: Dict[str, Any] = {}
    if body.get("step") is not None:
        options["step"] = body["step"]
    view = _view(request)
    if not view.as_stored:
        options["detections"] = _VisibleDetections(service.detections, view)
    begin = time.perf_counter()
    try:
        report = service.backtest(rule, start, end, run=run, **options)
    except BacktestError as err:
        raise ApiError.bad_request(err.message, "invalid_backtest", field=err.field)
    took = int((time.perf_counter() - begin) * 1000)
    return backtest_view(report, took, report.get("exceptions_applied", 0))


# --------------------------------------------------------------------------- every rule at once

#: The most alerts one check of past data opens, and the most for one rule.
AUDITED_RULE_IDS = 200       # rule ids listed in the audit event of a check of many rules
MAX_OPENED = 1000
MAX_OPENED_PER_RULE = 200


def _job_or_404(app: Any, request: Any) -> Any:
    """The job, when the caller may read what it found: it was made under some data
    scope, and only a caller who has that same scope, or who is not limited and reads
    every built-in index the account it was made as could read, sees it
    (`Visibility.may_read_output`)."""
    job = _detect(app).hunts.get(request.params["id"])
    if job is None or not _view(request).may_read_output(job.made_under):
        raise ApiError.not_found("backtest")
    return job


def _job_answer(job: Any) -> Any:
    if job.state == "failed":
        error = job.error or {}
        status = error.get("status") if isinstance(error.get("status"), int) else 500
        raise ApiError(status, error.get("code") or "backtest_failed",
                       error.get("message") or "The check of past data failed.")
    return job.view()


def backtest_rules(app: Any, request: Any) -> Any:
    """Check past data against many rules at once: the backtest of every selected rule
    over one range, side by side. Body: `start`, `end` (required), and optionally
    `rule_ids`, `pack_ids`, `source_types`, `severity`, `status`, `index`, `max_rules`,
    `step`, `open_alerts`, `notify`, `async`, `wait_seconds`. See `trailgrep.detect.hunt`.

    The events are read as the caller, so a data scope applies exactly as in the
    backtest of one rule. Answers 200 with the result when it is ready within
    `wait_seconds`, else 202 with the job to ask for at `GET /v1/rules/backtest/{id}`.
    `open_alerts` opens real alerts for what active rules would have raised; it needs
    `alerts:write` and a data scope that is not limited, because an alert is a shared
    record and must be made from all of the data."""
    from trailgrep.detect import hunt
    from trailgrep.detect.alerting import iso
    from trailgrep.detect.backtesting import MAX_RANGE_SECONDS, BacktestError, _step_seconds
    from trailgrep.detect.tuning import effective_rule
    from trailgrep.query import format_query
    service = _detect(app)
    body = request.json_object()
    try:
        options = hunt.check_request(body)
        if options["step"] is not None:
            _step_seconds(options["step"])
    except (hunt.HuntError, BacktestError) as err:
        raise ApiError.bad_request(err.message, "invalid_backtest", field=err.field)
    span = body.get("range") if isinstance(body.get("range"), dict) else body
    start, end = _moment(app, span.get("start"), "start"), _moment(app, span.get("end"), "end")
    for name, value in (("start", start), ("end", end)):
        if value is None:
            raise ApiError.bad_request("`%s` is required: a time such as 2026-12-01T00:00:00Z "
                                       "or -30d." % name, "invalid_backtest", field=name)
    if not end > start:
        raise ApiError.bad_request("`end` must be after `start`.", "invalid_backtest",
                                   field="end")
    if end - start > MAX_RANGE_SECONDS:
        raise ApiError.bad_request("A backtest covers at most %d days."
                                   % (MAX_RANGE_SECONDS // 86400), "invalid_backtest",
                                   field="start")
    view = _view(request)
    if options["open_alerts"]:
        if not request.access.allowed("alerts:write"):
            raise ApiError.forbidden("Opening alerts needs the permission alerts:write.",
                                     needs=["alerts:write"])
        if not view.unrestricted:
            raise ApiError.forbidden(
                "Your role reads a part of the data. Alerts are shared, so they are opened "
                "only from all of it: run the check without `open_alerts`, or ask someone "
                "whose role is not limited to open them.", reason="data_scope")
    index = options["index"]
    if index and "*" not in index and "?" not in index:
        if not view.reads(index):
            raise ApiError.forbidden("Your role may not read the index `%s`." % index,
                                     reason="data_scope")
        engine = getattr(app, "engine", None)
        try:
            known = set(engine.list_indexes()) if engine is not None else None
        except Exception:  # noqa: BLE001 - then the searches say what is wrong
            known = None
        if known is not None and index not in known:
            raise ApiError.bad_request("There is no index `%s`." % index, "invalid_backtest",
                                       field="index")
    loaded, _ = service.rulebook.load()
    if options["selection"] == "threat_intel":
        options["threat_tables"] = service.threat_tables()
    rules, left_out = hunt.select(loaded, options)
    rules = [effective_rule(rule, service.overrides.get(rule.id)) for rule in rules]
    detections = None if view.as_stored else _VisibleDetections(service.detections, view)
    source = getattr(request, "source", "api")
    opening = threading.Lock()
    left = [MAX_OPENED]

    def search(query: Any, low: float, high: float, limit: int, after: Any = None) -> Any:
        on = {} if after is None else {"after": after}   # as in `backtest_rule`
        return app.query(request, format_query(query), low, high, limit=limit,
                         max_scan=2000000, source=source, **on)

    # What the rules of this check raise, kept in memory for its correlation rules. It
    # is made from searches run as the caller, so it is inside their data scope.
    findings = hunt.Findings(rules)

    def work(job: Any) -> Dict[str, Any]:
        def one(rule: Any) -> Dict[str, Any]:
            extra: Dict[str, Any] = {}
            if options["step"] is not None:
                extra["step"] = options["step"]
            if rule.is_correlation:
                extra["detections"] = findings.reader(
                    rule, detections if detections is not None else service.detections)
            elif detections is not None:
                extra["detections"] = detections
            if options["open_alerts"]:
                extra["max_returned"] = MAX_OPENED_PER_RULE
            if findings.keeps(rule.id):
                extra["on_raised"] = lambda raised: findings.add(rule.id, raised)
            try:
                found = service.backtest(hunt.pin_index(rule, index), start, end, run=search,
                                         **extra)
            except Exception:
                findings.settle(rule.id, error=True)
                raise
            findings.settle(rule.id, found)
            if rule.is_correlation:
                account = findings.account(rule)
                found["member_rules"] = account["member_rules"]
                found["warnings"] = list(found.get("warnings") or []) + account["warnings"]
                if account["partial"]:
                    found["partial"] = found["lower_bound"] = True
            if options["open_alerts"]:
                with opening:
                    counts = service.open_backtest_alerts(
                        rule, found, options["notify"], request.principal, job.id, left[0])
                    left[0] -= counts["opened"]
                found.update(alerts_opened=counts["opened"], alerts_existing=counts["existing"],
                             alerts_muted=counts["muted"],
                             alerts_not_opened=counts["not_opened"])
            return found

        begin = time.perf_counter()
        rows = hunt.run(rules, one, service.hunt_workers, job.note, job.stopped)
        return hunt.report(rows, int((time.perf_counter() - begin) * 1000), len(rules),
                           left_out, start=iso(start), end=iso(end), index=index,
                           open_alerts=options["open_alerts"], notify=options["notify"],
                           cancelled=job.stopped(), **({
                               "selection": options["selection"],
                               "threat_tables": list(options.get("threat_tables") or [])}
                               if options["selection"] else {}))

    asked = {"start": iso(start), "end": iso(end), "index": index,
             "open_alerts": options["open_alerts"], "notify": options["notify"],
             "rules": len(rules)}
    if options["selection"]:
        asked["selection"] = options["selection"]
        asked["threat_tables"] = list(options.get("threat_tables") or [])
    from trailgrep.detect.store import _actor_name
    try:
        job = service.hunts.start(work, len(rules), _actor_name(request.principal),
                                  view.fingerprint(), asked)
    except hunt.HuntError as err:
        raise ApiError(429, err.code, err.message)
    # What was asked, by whom, and under which job the result is kept. The rule ids
    # are listed up to a point: the selection that made them is recorded in full.
    selection = dict((name, options[name]) for name in (
        "rule_ids", "pack_ids", "source_types", "severity", "status", "max_rules", "step",
        "selection")
        if options.get(name) not in (None, [], ()))
    _audit(app, request, "rule.backtest_all", job.id, dict(
        asked, job_id=job.id, selection=selection,
        rule_ids=[rule.id for rule in rules][:AUDITED_RULE_IDS],
        rules_over_limit=int(left_out.get("over_limit") or 0)), kind="backtests")
    if options["open_alerts"]:
        _audit(app, request, "alert.backfill", job.id, dict(asked, job_id=job.id),
               kind="backtests")
    if job.wait(options["wait_seconds"]):
        return _job_answer(job)
    return Response.json(job.view(), status=202,
                         headers=[("Location", "/v1/rules/backtest/%s" % job.id)])


def get_backtest_job(app: Any, request: Any) -> Any:
    """Progress of a check of past data and, once it is over, its result. The record is
    kept in the detect state file, so this answers after a restart too; a check that was
    running when the server stopped is `failed` with the code `backtest_interrupted`."""
    job = _job_or_404(app, request)
    return job.view()


def list_backtest_jobs(app: Any, request: Any) -> Any:
    """The checks of past data that are kept, newest first: each with its progress, its
    request and, once it is over, its `summary` (the lines of the rules are in
    `GET /v1/rules/backtest/{id}`). A caller sees the checks whose result they may
    read: the ones made under the very data scope they have, and, when their role is not
    limited, the ones made by an account that could read no built-in index (`_audit`,
    `_usage`, `_detections`) that they do not read themselves."""
    from trailgrep.detect.hunt import KEEP_JOBS
    view = _view(request)
    limit = request.int_query("limit", KEEP_JOBS, minimum=1, maximum=KEEP_JOBS)
    hunts = _detect(app).hunts
    items = [job.view(rows=False) for job in hunts.all()
             if view.may_read_output(job.made_under)]
    return {"items": items[:limit], "total": len(items), "next": None,
            "kept": hunts.keep, "kept_days": int(hunts.keep_seconds // 86400)}


def cancel_backtest_job(app: Any, request: Any) -> Any:
    """Stop a running check after the rules it is on. What it found so far is kept."""
    job = _job_or_404(app, request)
    _detect(app).hunts.cancel(job.id)
    return job.view(result=False)


def _archive(request: Any) -> bytes:
    kind = request.content_type
    if kind.startswith("multipart/form-data"):
        from email.parser import BytesParser
        from email.policy import HTTP
        head = ("Content-Type: %s\r\n\r\n" % request.header("content-type")).encode("latin-1")
        for part in BytesParser(policy=HTTP).parsebytes(head + request.body).iter_parts():
            if part.get_filename():
                return part.get_payload(decode=True) or b""
        raise ApiError.bad_request("The form has no file. Attach the archive as a file field.")
    if kind == "application/json":
        text = request.json_object().get("archive")
        if not isinstance(text, str):
            raise ApiError.bad_request("Send the archive as the request body, or as base64 "
                                       "text in `archive`.", field="archive")
        try:
            return base64.b64decode(text, validate=True)
        except ValueError:
            raise ApiError.bad_request("`archive` is not valid base64.", field="archive")
    return request.body


def sync_rules(app: Any, request: Any) -> Any:
    from trailgrep.detect.alerting import iso
    from trailgrep.detect.sync import SyncError
    try:
        report = _detect(app).sync(_archive(request), request.principal,
                                   dry_run=request.bool_query("dry_run"),
                                   prune=request.bool_query("prune", True),
                                   run_tests=not request.bool_query("skip_tests"),
                                   can_promote=_can_promote(request))
    except SyncError as err:
        if err.code == "forbidden":
            raise ApiError.forbidden(err.message, needs=["rules:promote"])
        # `rule_changed`: a rule was changed while the archive was checked (409, as for
        # a promotion); nothing was written and the same archive can be sent again.
        raise ApiError({"too_large": 413, "rule_changed": 409}.get(err.code, 400), err.code,
                       err.message, errors=err.problems[:200], error_count=len(err.problems))
    out: Dict[str, Any] = {key: len(report[key])
                           for key in ("created", "updated", "deleted", "unchanged")}
    out.update({"errors": [], "applied": report["applied"], "dry_run": report["dry_run"],
                "rules": report["rules"], "files": report["files"], "tests": report["tests"],
                "changes": {key: report[key] for key in ("created", "updated", "deleted")},
                "commit": request.str_query("commit"), "synced_at": iso(app.now())})
    return out


def list_exceptions(app: Any, request: Any) -> Any:
    from trailgrep.detect.views import exception_view
    book = _detect(app).rulebook
    book.get(request.params["id"])
    items = [exception_view(record) for record in book.exceptions(request.params["id"])]
    return {"items": items, "total": len(items), "next": None}


def create_exception(app: Any, request: Any) -> Any:
    """Add an exception to a rule. On an active rule it takes alerts away, exactly as a
    mute does, so it needs `rules:promote`; on a rule in staging or paused `rules:write`
    is enough. The audit record says which rule, in which status, what is exempted, why
    and until when."""
    from trailgrep.detect.views import exception_view
    service = _detect(app)
    rule_id = request.params["id"]
    body = dict(request.json_object())
    body.pop("author", None)                      # the author is the caller, always
    record = service.rulebook.add_exception(rule_id, body, request.principal,
                                            _can_promote(request))
    shown = exception_view(record)
    rule, _ = service.rulebook.get(rule_id)
    _audit(app, request, "rule_exception.create", rule_id,
           {"exception_id": shown.get("id"), "filter": shown.get("filter"),
            "reason": shown.get("reason"), "expires_at": shown.get("expires_at"),
            "rule_status": rule.status, "silences_alerts": rule.status == "active"})
    return Response.created(shown)


def delete_exception(app: Any, request: Any) -> Any:
    """Remove an exception. That makes the rule alert on more, never on less, so
    `rules:write` is enough whatever the rule's status."""
    service = _detect(app)
    rule_id = request.params["id"]
    service.rulebook.delete_exception(rule_id, request.params["eid"], request.principal)
    _audit(app, request, "rule_exception.delete", rule_id,
           {"exception_id": request.params["eid"]})
    return {"deleted": True, "id": request.params["eid"]}


# --------------------------------------------------------------------------- versions


def _version_number(value: Any) -> Any:
    text = str(value)
    return int(text) if text.isdigit() and len(text) <= 9 else None


def list_versions(app: Any, request: Any) -> Any:
    """Every kept version of a rule, newest first: number, who, when, what kind of change
    and which keys changed. The newest is the rule as it is now."""
    items = _detect(app).rulebook.versions(request.params["id"])
    from trailgrep.detect.state import MAX_VERSIONS
    return {"items": items, "total": len(items), "next": None, "kept": MAX_VERSIONS}


def get_version(app: Any, request: Any) -> Any:
    return _detect(app).rulebook.version(request.params["id"],
                                         _version_number(request.params["n"]))


def revert_rule(app: Any, request: Any) -> Any:
    """Make the rule what it was in an earlier version. The status is kept, and the
    change follows the rules of any change: without `rules:promote`, reverting what an
    active rule detects sends it to staging."""
    service = _detect(app)
    rule_id = request.params["id"]
    number = request.json_object().get("version")
    rule, record, notes = service.rulebook.revert(rule_id, number, request.principal,
                                                  _can_promote(request))
    view = _rule_page(request, service, rule, record, notes)
    _audit(app, request, "rule.revert", rule_id,
           {"reverted_to": number, "version": view.get("history_version"),
            "status": rule.status})
    return view


# --------------------------------------------------------------------------- tuning


def _pack_id(record: Any) -> Optional[str]:
    value = record.body.get("pack")
    return value if isinstance(value, str) and value else None


def get_overrides(app: Any, request: Any) -> Any:
    from trailgrep.detect.tuning import override_view
    service = _detect(app)
    rule, _ = service.rulebook.get(request.params["id"])
    return {"rule_id": rule.id,
            "overrides": override_view(rule, service.tuning.get_override(rule.id)),
            "effective_severity": service.tuning_of(rule)["effective_severity"]}


def put_overrides(app: Any, request: Any) -> Any:
    """Replace the overrides of a rule: `severity` and `dedup` used instead of the rule's
    own. The rule is not edited, so the overrides survive a pack upgrade and a sync. A
    key that is null or left out is not overridden; `{}` removes them all."""
    service = _detect(app)
    rule, _ = service.rulebook.get(request.params["id"])
    found = service.tuning.set_override(rule.id, request.json_object(), request.principal,
                                        _can_promote(request))
    _audit(app, request, "rule.override", rule.id,
           {"severity": (found or {}).get("severity"), "dedup": (found or {}).get("dedup"),
            "rule_severity": rule.severity, "removed": found is None})
    return get_overrides(app, request)


def list_windows(app: Any, request: Any) -> Any:
    """The maintenance windows that cover a rule: its own and those of its pack. Ended
    windows are left out unless `?ended=true`."""
    from trailgrep.detect.tuning import window_view
    service = _detect(app)
    _, record = service.rulebook.get(request.params["id"])
    now = app.now()
    items = [window_view(window, now) for window in service.tuning.windows_of_rule(
        record.id, _pack_id(record), request.bool_query("ended"))]
    return {"items": items, "total": len(items), "next": None}


def create_window(app: Any, request: Any) -> Any:
    """Mute a rule from `start` (default now) to `end`, or for `duration`. The rule is
    still evaluated and its detections are recorded, marked `muted`; no alert is opened
    and nothing is delivered."""
    from trailgrep.detect.tuning import window_view
    service = _detect(app)
    rule_id = request.params["id"]
    window = service.tuning.add_window("rule", rule_id, request.json_object(),
                                       request.principal, _can_promote(request))
    shown = window_view(window, app.now())
    _audit(app, request, "rule.mute", rule_id,
           {"window_id": shown["id"], "start": shown["start"], "end": shown["end"],
            "reason": shown["reason"]})
    return Response.created(shown)


def delete_window(app: Any, request: Any) -> Any:
    """End a maintenance window of the rule now (it is kept, ending now, and what it
    muted stays muted), or remove one that has not started or is over. A window of the
    rule's pack is ended on the pack."""
    from trailgrep.detect.tuning import window_view
    service = _detect(app)
    rule_id = request.params["id"]
    window = service.tuning.delete_window("rule", rule_id, request.params["wid"],
                                          _can_promote(request))
    shown = window_view(window, app.now())
    _audit(app, request, "rule.unmute", rule_id,
           {"window_id": shown["id"], "start": shown["start"], "end": shown["end"],
            "ended_early": bool(window.get("ended"))})
    return {"deleted": not window.get("ended"), "ended": bool(window.get("ended")),
            "id": shown["id"], "end": shown["end"]}


# --------------------------------------------------------------------------- alerts


def _alert_error(err: Any) -> ApiError:
    if getattr(err, "status", 400) == 409:      # the alert is in another case
        return ApiError(409, "conflict", err.message, field=err.field)
    return ApiError.bad_request(err.message, "invalid_alert_change", field=err.field)


def _case_change(app: Any, request: Any, view: Any, changes: Dict[str, Any],
                 alert_ids: Any) -> None:
    """A change of `case_id` changes a case as well: the alert joins or leaves its list.
    So the caller needs the right to change cases, and for a caller with a limited data
    scope the rules of the case routes hold here too:

    - A case they may not see does not exist for them. It is refused here in the words
      and at the place of an id that names no case, so that the two cannot be told
      apart, whatever else the request holds.
    - They take no alert out of a case they may not see.
    - They put no alert into a case when their role hides a part of that alert: the
      case would hold more than they may see, so it would be gone for them and they
      could not take the alert out again.
    - An alert they may not see at all is not judged here. The route answers for it as
      for an alert that does not exist, whether or not it is in a case."""
    if "case_id" not in changes:
        return
    access = getattr(request, "access", None)
    if access is not None and not access.allowed("cases:write"):
        raise ApiError.forbidden("Linking an alert to a case, or unlinking it, changes "
                                 "the case. Your role does not allow changing cases.")
    case_id = changes["case_id"]
    if view.as_stored:
        return
    linking = isinstance(case_id, str) and bool(case_id.strip())
    if linking:
        record = app.store.find("cases", case_id)
        if record is None or not view.case(app.store, record):
            raise ApiError.bad_request("there is no case with id %s" % case_id,
                                       "invalid_alert_change", field="case_id")
    elif case_id is not None:
        return                              # no case id: the change itself is refused
    for alert_id in alert_ids:
        alert = app.store.find("alerts", alert_id) if isinstance(alert_id, str) else None
        shown = view.alert(dict(alert.body, id=alert.id)) if alert is not None else None
        if shown is None:
            continue
        if linking and shown.get("redacted"):
            raise ApiError.forbidden(
                "Your role hides a part of the alert %s, and a case is shown only to "
                "those who may see all of its alerts. Somebody who may see all of the "
                "alert can link it to the case." % alert_id)
        held = None if linking else alert.body.get("case_id")
        record = app.store.find("cases", held) if isinstance(held, str) else None
        if record is not None and not view.case(app.store, record):
            raise ApiError.forbidden(
                "The alert %s is in a case that holds more than you may see, so it "
                "cannot be taken out of that case here." % alert_id)


def _view(request: Any) -> Any:
    """What the caller may see of alerts: their data scope applied to stored alerts."""
    from trailgrep.server.visibility import Visibility
    return Visibility.of(request)


def _redacted(shown: Dict[str, Any], alert: Dict[str, Any]) -> Dict[str, Any]:
    """Say on the answer what the caller's role withheld, when it withheld something."""
    if alert.get("redacted"):
        from trailgrep.server.visibility import REDACTED_NOTE
        shown["redacted"] = list(alert["redacted"])
        shown["redacted_note"] = REDACTED_NOTE
    return shown


class _Sla(object):
    """The response targets in force for one request, read once."""

    def __init__(self, app: Any) -> None:
        from trailgrep.detect import sla
        self.targets, self.problems = sla.targets_of(app)
        self.now = float(app.now())
        self._sla = sla

    def of(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        return self._sla.sla_of(alert, self.targets, self.now)

    def passes(self, alert: Dict[str, Any], wanted: Optional[str]) -> bool:
        return wanted is None or self._sla.matches(alert, wanted, self.targets, self.now)


def _summary(alert: Dict[str, Any], sla: Optional[_Sla] = None) -> Dict[str, Any]:
    from trailgrep.detect.views import alert_summary
    shown = alert_summary(alert)
    if sla is not None:
        shown["sla"] = sla.of(alert)
    return _redacted(shown, alert)


def _visible_alert(service: Any, view: Any, alert_id: str) -> Dict[str, Any]:
    """The stored alert as the caller may see it. An alert outside their data scope is
    answered exactly like one that does not exist."""
    alert = view.alert(service.detections.get_alert(alert_id))
    if alert is None:
        raise ApiError.not_found("alert")
    return alert


def _alert_page(service: Any, alert: Dict[str, Any], view: Any) -> Dict[str, Any]:
    """`alert` is the alert as the caller may see it (`view.alert`)."""
    shown = _alert_page_of(service, alert, view)
    shown["sla"] = _Sla(service.app).of(alert)
    return shown


def _alert_page_of(service: Any, alert: Dict[str, Any], view: Any) -> Dict[str, Any]:
    from trailgrep.detect.views import alert_view
    try:
        rule = service.rulebook.get(str(alert.get("rule_id")))[0]
    except ApiError:
        rule = None                               # the rule was deleted since
    earlier = view.alerts(
        item for item in service.detections.all_alerts(rule_id=alert.get("rule_id"))
        if item.get("id") != alert.get("id")
        and item.get("dedup_key") == alert.get("dedup_key"))[:10]
    return _redacted(
        alert_view(alert, rule, service.detections.list_deliveries(alert_id=alert["id"]),
                   earlier), alert)


def list_alerts(app: Any, request: Any) -> Any:
    from trailgrep.detect.store import AlertError
    service = _detect(app)
    filters = {"status": request.list_query("status") or None,
               "severity": request.list_query("severity") or None,
               "rule_id": request.list_query("rule_id") or None,
               "assignee": request.str_query("assignee"), "tag": request.str_query("tag"),
               "start": _moment(app, request.str_query("start"), "start"),
               "end": _moment(app, request.str_query("end"), "end")}
    limit = request.int_query("limit", 50, minimum=1, maximum=500)
    wanted = request.str_query("sla") or None
    if wanted not in (None, "breached", "at_risk"):
        raise ApiError.bad_request("`sla` must be breached or at_risk.", field="sla")
    view = _view(request)
    sla = _Sla(app)
    try:
        if view.as_stored and wanted is None:
            items, cursor = service.detections.list_alerts(
                limit=limit, cursor=request.str_query("cursor"), **filters)
            total = service.detections.count_alerts(**filters)
        else:
            # The caller's data scope decides alert by alert, and so does a response
            # target (it depends on the time now). The store reads on from the cursor
            # until the page is full of alerts that pass, so the cursor is the same
            # position in the order as for anyone else: an alert that leaves the list
            # between two pages moves nothing. `total` counts only what they may see.
            def shown(alert: Dict[str, Any]) -> Optional[Dict[str, Any]]:
                alert = view.alert(alert)
                return alert if alert is not None and sla.passes(alert, wanted) else None

            items, cursor = service.detections.list_alerts(
                limit=limit, cursor=request.str_query("cursor"), keep=shown, **filters)
            total = service.detections.count_alerts(keep=shown, **filters)
    except AlertError as err:
        raise _alert_error(err)
    return {"items": [_summary(alert, sla) for alert in items], "next": cursor, "total": total}


def alert_metrics(app: Any, request: Any) -> Any:
    """How alerts were answered: counts, time to acknowledge and to resolve, response
    targets met and breached, and open alerts by age, in total and per `group_by`
    (`severity`, `rule`, `assignee` or `source_type`). `start` and `end` choose the
    alerts by when they were opened (default: the last 30 days). Only the alerts the
    caller may see are counted. See `trailgrep.detect.sla`."""
    from trailgrep.detect import sla as targets
    service = _detect(app)
    now = float(app.now())
    start = _moment(app, request.str_query("start"), "start")
    end = _moment(app, request.str_query("end"), "end")
    end = now if end is None else end
    start = end - 30 * 86400 if start is None else start
    if not end > start:
        raise ApiError.bad_request("`end` must be after `start`.", field="end")
    found, problems = targets.targets_of(app)
    visible = _view(request).alerts(service.detections.all_alerts())
    try:
        out = targets.metrics(visible, found, now, start, end,
                              request.str_query("group_by") or "severity")
    except targets.SlaError as err:
        raise ApiError.bad_request(err.message, field=err.field)
    out["problems"] = problems
    return out


def get_alert_sla(app: Any, request: Any) -> Any:
    """The response targets in force, per severity, and the defaults. `version` is the
    version of the stored setting (0: nothing is stored), for the `PUT` that follows."""
    from trailgrep.detect import sla
    version = app.store.setting_version(sla.SETTING)        # before the value is read
    found, problems = sla.targets_of(app)
    return {"targets": sla.targets_view(found), "defaults": sla.targets_view(sla.validate(None)),
            "at_risk_share": sla.AT_RISK_SHARE, "problems": problems, "version": version}


def put_alert_sla(app: Any, request: Any) -> Any:
    """Set the response targets: `{"value": {"critical": {"acknowledge": "10m"}, ...}}`.
    What is not named keeps its default; `null` for a severity or a target means none.
    The value is checked before it is stored (the setting `alert_sla`). With `version`
    (the one `GET` gave) the targets are stored only while the setting is still at
    that version; otherwise the answer is 409 `version_conflict` and nothing is
    stored. Without `version` they replace whatever is there."""
    from trailgrep.detect import sla
    body = request.json_object()
    if "value" not in body:
        raise ApiError.bad_request('Send the targets as {"value": {...}}.', field="value")
    try:
        sla.validate(body["value"])
    except sla.SlaError as err:
        raise ApiError.bad_request(err.message, "invalid_alert_sla", field=err.field)
    app.store.set_setting(sla.SETTING, body["value"], request.principal,
                          version=body.get("version"))
    return get_alert_sla(app, request)


def get_alert(app: Any, request: Any) -> Any:
    service = _detect(app)
    view = _view(request)
    return _alert_page(service, _visible_alert(service, view, request.params["id"]), view)


def _changes(body: Dict[str, Any]) -> Dict[str, Any]:
    """The triage change in a request body. `acknowledge`, `close` and `reopen` are
    accepted as `{"action": ...}` too."""
    changes = {key: value for key, value in body.items() if key not in ("ids", "action")}
    action = body.get("action")
    if action is not None:
        status = {"acknowledge": "acknowledged", "close": "closed", "reopen": "open"}.get(action)
        if status is None:
            raise ApiError.bad_request("`action` must be acknowledge, close or reopen.",
                                       field="action")
        changes.setdefault("status", status)
    return changes


def update_alert(app: Any, request: Any) -> Any:
    from trailgrep.detect.store import AlertError
    service = _detect(app)
    view = _view(request)
    _visible_alert(service, view, request.params["id"])   # 404 before anything changes
    changes = _changes(request.json_object())
    _case_change(app, request, view, changes, [request.params["id"]])
    try:
        alert = service.update_alert(request.params["id"], changes, request.principal)
    except AlertError as err:
        raise _alert_error(err)
    alert = view.alert(alert)
    if alert is None:
        raise ApiError.not_found("alert")
    return _alert_page(service, alert, view)


def update_alerts(app: Any, request: Any) -> Any:
    """The same change on several alerts. Alerts that cannot be changed are listed in
    `failed`; the others are changed."""
    from trailgrep.detect.store import AlertError
    service = _detect(app)
    view = _view(request)
    body = request.json_object()
    ids = body.get("ids")
    if not isinstance(ids, list) or not ids or not all(isinstance(item, str) for item in ids):
        raise ApiError.bad_request("`ids` must be a list of alert ids.", field="ids")
    if len(ids) > 500:
        raise ApiError.bad_request("Change at most 500 alerts at once.", field="ids")
    changes = _changes(body)
    _case_change(app, request, view, changes, ids)
    sla = _Sla(app)
    updated, failed = [], []
    for alert_id in dict.fromkeys(ids):
        if not view.as_stored \
                and view.alert(service.detections.get_alert(alert_id)) is None:
            failed.append({"id": alert_id, "error": "No such alert."})   # outside their scope
            continue
        try:
            alert = service.update_alert(alert_id, changes, request.principal)
        except AlertError as err:
            # A 409 is about this alert (it is in another case), not about the change.
            if not updated and not failed and getattr(err, "status", 400) != 409:
                raise _alert_error(err)           # the change itself is wrong: nothing done
            failed.append({"id": alert_id, "error": err.message})
            continue
        alert = view.alert(alert)
        if alert is None:
            failed.append({"id": alert_id, "error": "No such alert."})
        else:
            updated.append(_summary(alert, sla))
    return {"updated": len(updated), "failed": failed, "items": updated}


# --------------------------------------------------------------------------- sinks


def _sink_error(err: Any) -> ApiError:
    return ApiError(err.status, "invalid_sink", err.message, field=err.field)


def list_sink_types(app: Any, request: Any) -> Any:
    """Every destination type: its name, a one-line summary and the fields of its form
    (name, type, required, secret, default, help), in name order."""
    from trailgrep.sinks import sink_schemas
    items = sink_schemas()
    return {"items": items, "total": len(items), "next": None}


def preview_sink(app: Any, request: Any) -> Any:
    """What a destination would send for an alert, without sending it.

    Body: `type` (a destination type) and optionally `config` (default: the type's
    example), `rule` (an alert with templates to try; default: none), `sample` (a
    detection; default: the built-in sample), `name` and `action` (`trigger` or
    `resolve`). A config or template that does not work comes back as `ok: false` with
    the reason; that is an answer, not a failure of the request. Secrets in the config
    are hidden in the result."""
    from trailgrep.sinks import render_preview
    body = request.json_object()
    unknown = sorted(set(body) - {"type", "config", "rule", "sample", "name", "action"})
    if unknown:
        raise ApiError.bad_request("Unknown field: %s. Send type, config, rule, sample, name "
                                   "and action only." % ", ".join(unknown), field=unknown[0])
    kind = body.get("type")
    if not isinstance(kind, str) or not kind.strip():
        raise ApiError.bad_request("`type` is required: the destination type, such as slack. "
                                   "GET /v1/sink-types lists them.", field="type")
    for name in ("config", "rule", "sample"):
        if body.get(name) is not None and not isinstance(body[name], dict):
            raise ApiError.bad_request("`%s` must be an object." % name, field=name)
    action = body.get("action", "trigger")
    if action not in ("trigger", "resolve"):
        raise ApiError.bad_request("`action` must be trigger or resolve.", field="action")
    config = getattr(app, "config", None) or {}
    return render_preview(body.get("rule") or {}, body.get("sample"), kind.strip().lower(),
                          body.get("config"), body.get("name"),
                          config.get("public_url") or "https://trailgrep.example.com", action)


def list_sinks(app: Any, request: Any) -> Any:
    items = _detect(app).sinks.list()
    return {"items": items, "total": len(items), "next": None}


def create_sink(app: Any, request: Any) -> Any:
    from trailgrep.detect.sinkadmin import SinkProblem
    try:
        sink = _detect(app).sinks.create(request.json_object(), request.principal)
    except SinkProblem as err:
        raise _sink_error(err)
    return Response.created(sink, "/v1/sinks/%s" % sink["id"])


def get_sink(app: Any, request: Any) -> Any:
    sink = _detect(app).sinks.get(request.params["id"])
    if sink is None:
        raise ApiError.not_found("sink")
    return sink


def update_sink(app: Any, request: Any) -> Any:
    from trailgrep.detect.sinkadmin import SinkProblem
    try:
        sink = _detect(app).sinks.update(request.params["id"], request.json_object(),
                                         request.principal)
    except SinkProblem as err:
        raise _sink_error(err)
    if sink is None:
        raise ApiError.not_found("sink")
    return sink


def delete_sink(app: Any, request: Any) -> Any:
    if not _detect(app).sinks.delete(request.params["id"], request.principal):
        raise ApiError.not_found("sink")
    return {"deleted": True, "id": request.params["id"]}


def test_sink(app: Any, request: Any) -> Any:
    """Send a marked test alert. The secret is read inside the service, never here."""
    result = _detect(app).sinks.test(request.params["id"])
    if result is None:
        raise ApiError.not_found("sink")
    return result
