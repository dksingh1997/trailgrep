"""`alerts`, `cases` and `sinks`."""

from typing import Any, Dict, List

from .. import output
from ..context import LIST_CAP, Context
from ..errors import CliError, UsageError
from ..parser import group, leaf
from ..times import TIME_HELP, epoch_of, resolve_time

SEVERITIES = ("info", "low", "medium", "high", "critical")
ALERT_STATUSES = ("open", "acknowledged", "closed")
CASE_STATUSES = ("open", "in_progress", "resolved")


def register(commands: Any, common: Any) -> None:
    alerts = group(commands, common, "alerts", "Read alerts")
    listing = leaf(alerts, common, "list", alerts_list, "List alerts, newest first")
    listing.add_argument("--since", default="-24h", metavar="TIME",
                         help="only alerts raised at or after this time (default -24h): %s"
                         % TIME_HELP)
    listing.add_argument("--severity", choices=SEVERITIES, action="append",
                         help="only this severity; repeat for more than one")
    listing.add_argument("--status", choices=ALERT_STATUSES, action="append",
                         help="only this status; repeat for more than one")
    listing.add_argument("--rule", metavar="ID", help="only alerts of this rule")
    listing.add_argument("--limit", type=int, default=100, metavar="N",
                         help="the most alerts to list (default 100)")
    show = leaf(alerts, common, "show", alerts_show,
                "Show one alert: why it fired and a sample of its events")
    show.add_argument("id", help="the id of the alert")

    cases = group(commands, common, "cases", "Read cases")
    clist = leaf(cases, common, "list", cases_list, "List cases, newest first")
    clist.add_argument("--status", choices=CASE_STATUSES, action="append",
                       help="only cases in this status; repeat for more than one")
    clist.add_argument("--limit", type=int, default=100, metavar="N",
                       help="the most cases to list (default 100)")
    cshow = leaf(cases, common, "show", cases_show,
                 "Show one case with its alerts, tasks and notes")
    cshow.add_argument("id", help="the id of the case")
    metrics = leaf(cases, common, "metrics", cases_metrics,
                   "Show case figures: opened, resolved, open now and time to resolve",
                   epilog="Only the cases you may see are counted.")
    metrics.add_argument("--start", metavar="TIME",
                         help="start of the period (default: 30 days before the end): %s; "
                              "or all, from the first case" % TIME_HELP)
    metrics.add_argument("--end", metavar="TIME", help="end of the period (default now)")

    sinks = group(commands, common, "sinks", "Manage alert destinations")
    leaf(sinks, common, "list", sinks_list, "List the alert destinations and their health")
    test = leaf(sinks, common, "test", sinks_test,
                "Send a marked test alert through a destination",
                epilog="Exit status 1 when the test message was not delivered.")
    test.add_argument("id", help="the id of the sink")


def _limit(ctx: Context) -> int:
    if ctx.args.limit < 1:
        raise UsageError("--limit must be 1 or more.")
    return int(ctx.args.limit)


# -- alerts ------------------------------------------------------------------------------


def _events(alert: Dict[str, Any]) -> Any:
    """How many events an alert counts. One that was made from a part of its window
    (`partial`) counted a lower bound, and says so."""
    count = alert.get("count")
    if alert.get("partial") is True and count is not None:
        return "at least %s" % count
    return count


ALERT_COLUMNS = [
    ("id", "id"), ("raised", lambda row: output.short_time(row.get("created_at"))),
    ("severity", "severity"), ("status", "status"), ("rule", "rule_id"),
    ("title", "title"), ("events", _events),
]


def alerts_list(ctx: Context) -> None:
    args = ctx.args
    limit = _limit(ctx)
    start = resolve_time(args.since, ctx.now, "--since")
    # One more than is listed: a list that stops at --limit says so.
    items = list(ctx.client().alerts.iter(limit=limit + 1, start=start,
                                          severity=args.severity, status=args.status,
                                          rule_id=args.rule))
    ctx.emit_list(items, ALERT_COLUMNS,
                  "No alert since %s. Widen the range with --since, for example --since -7d."
                  % start, cap=limit,
                  more="These are the newest %d alerts since %s; more match. Raise --limit, "
                       "or narrow with --since, --severity, --status or --rule."
                       % (limit, start))


def alerts_show(ctx: Context) -> None:
    alert = ctx.client().alerts.get(ctx.args.id)
    if ctx.json:
        ctx.write(output.to_json(alert))
        return
    why = alert.get("why") or {}
    ctx.write(output.record([
        ("id", alert.get("id")), ("title", alert.get("title")),
        ("severity", alert.get("severity")), ("status", alert.get("status")),
        ("rule", "%s (%s)" % (alert.get("rule_id"), alert.get("rule_name"))),
        ("raised", output.short_time(alert.get("created_at"))),
        ("events", _events(alert)),
        ("first event", output.short_time(alert.get("first_event_at"))),
        ("last event", output.short_time(alert.get("last_event_at"))),
        ("group", alert.get("group_value") or alert.get("group")),
        ("source type", alert.get("source_type")),
        ("assignee", alert.get("assignee")), ("verdict", alert.get("verdict")),
        ("case", alert.get("case_id")), ("tags", alert.get("tags")),
        ("why", why.get("text")), ("query", why.get("query")),
        ("runbook", alert.get("runbook_url")),
    ]))
    samples = [output.flatten(event) for event in alert.get("sample_events") or []
               if isinstance(event, dict)]
    if samples:
        names = output.event_columns(alert.get("sample_events") or [])
        ctx.write("")
        ctx.write("Sample events")
        ctx.write("")
        ctx.write(output.table(samples[:10], [(name, name) for name in names]))
    deliveries = alert.get("deliveries") or []
    if deliveries:
        ctx.write("")
        ctx.write("Deliveries")
        ctx.write("")
        ctx.write(output.table(deliveries, [
            ("sink", lambda row: row.get("sink_name") or row.get("sink") or row.get("sink_id")),
            ("status", "status"),
            ("at", lambda row: output.short_time(row.get("at") or row.get("time"))),
            ("error", "error")]))


# -- cases -------------------------------------------------------------------------------

CASE_COLUMNS = [
    ("id", "id"), ("title", "title"), ("severity", "severity"), ("status", "status"),
    ("owner", "owner"), ("alerts", "alert_count"),
    ("opened", lambda row: output.short_time(row.get("opened_at"))),
]


def cases_list(ctx: Context) -> None:
    limit = _limit(ctx)
    items = list(ctx.client().cases.iter(limit=limit + 1, status=ctx.args.status))
    ctx.emit_list(items, CASE_COLUMNS,
                  "No case matches. Cases are opened from alerts in the web app, or with "
                  "POST /v1/cases.", cap=limit,
                  more="These are the newest %d cases; there are more. Raise --limit, or "
                       "narrow with --status." % limit)


def _duration(seconds: Any) -> str:
    """Seconds as `2d 3h`, `4h 10m` or `90s`."""
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        return output.EMPTY
    seconds = int(seconds)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        return "%dd %dh" % (days, hours)
    if hours:
        return "%dh %dm" % (hours, minutes)
    return "%dm" % minutes if minutes else "%ds" % seconds


def cases_metrics(ctx: Context) -> None:
    args = ctx.args
    start = resolve_time(args.start, ctx.now, "--start", allow_all=True)
    end = resolve_time(args.end, ctx.now, "--end")
    first = epoch_of(args.start, ctx.now, "--start", allow_all=True)
    last = epoch_of(args.end, ctx.now, "--end")
    if first is not None and first >= (ctx.now if last is None else last):
        raise UsageError("--start must be before --end.")
    found = ctx.client().cases.metrics(start=start, end=end)
    if ctx.json:
        ctx.write(output.to_json(found))
        return
    window, now_open = found.get("window") or {}, found.get("open_now") or {}
    took = found.get("time_to_resolve") or {}
    severity = now_open.get("by_severity") or {}
    ctx.write(output.record([
        ("period", "%s to %s" % (output.short_time(window.get("start")),
                                 output.short_time(window.get("end")))),
        ("opened", found.get("opened")), ("resolved", found.get("resolved")),
        ("merged", found.get("merged")),
        ("open now", now_open.get("total")),
        ("open by severity", ", ".join(
            "%s %s" % (name, severity[name]) for name in
            ("critical", "high", "medium", "low", "info") if severity.get(name)) or None),
        ("time to resolve, median", _duration(took.get("median_seconds"))),
        ("time to resolve, 90th percentile", _duration(took.get("p90_seconds"))),
    ]))
    owners = [row for row in found.get("by_owner") or [] if isinstance(row, dict)]
    if owners:
        names = [name for name in owners[0] if not isinstance(owners[0][name], (dict, list))]
        ctx.write("")
        ctx.write("By owner")
        ctx.write("")
        ctx.write(output.table(owners, [(name.replace("_", " "), name) for name in names]))
    reasons = [row for row in found.get("by_resolution") or [] if isinstance(row, dict)]
    if reasons:
        names = [name for name in reasons[0] if not isinstance(reasons[0][name], (dict, list))]
        ctx.write("")
        ctx.write("By resolution")
        ctx.write("")
        ctx.write(output.table(reasons, [(name.replace("_", " "), name) for name in names]))
    if found.get("note"):
        ctx.note(found["note"])


def _tasks(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [task for task in case.get("tasks") or [] if isinstance(task, dict)]


def cases_show(ctx: Context) -> None:
    case = ctx.client().cases.get(ctx.args.id)
    if ctx.json:
        ctx.write(output.to_json(case))
        return
    ctx.write(output.record([
        ("id", case.get("id")), ("title", case.get("title")),
        ("severity", case.get("severity")), ("status", case.get("status")),
        ("owner", case.get("owner")), ("tags", case.get("tags")),
        ("opened", "%s by %s" % (output.short_time(case.get("opened_at")),
                                 case.get("opened_by") or "-")),
        ("resolved", output.short_time(case.get("resolved_at"))),
        ("resolution", case.get("resolution")),
        ("alerts", case.get("alert_count")), ("notes", case.get("note_count")),
        ("tasks", "%s of %s done" % (case.get("tasks_done", 0), case.get("task_count", 0))),
        ("description", case.get("description")),
    ]))
    alerts = [alert for alert in case.get("alerts") or [] if isinstance(alert, dict)]
    if alerts:
        ctx.write("")
        ctx.write("Alerts")
        ctx.write("")
        ctx.write(output.table(alerts, ALERT_COLUMNS))
    if _tasks(case):
        ctx.write("")
        ctx.write("Tasks")
        ctx.write("")
        ctx.write(output.table(_tasks(case), [
            ("done", lambda row: bool(row.get("done"))), ("task", "text"),
            ("assignee", "assignee")]))


# -- sinks -------------------------------------------------------------------------------

SINK_COLUMNS = [
    ("id", "id"), ("name", "name"), ("type", "type"), ("enabled", "enabled"),
    ("status", "status"),
    ("last delivery", lambda row: output.short_time(row.get("last_delivery_at"))),
    ("failures 24h", "failures_24h"), ("last error", "last_error"),
]


def sinks_list(ctx: Context) -> None:
    items = list(ctx.client().sinks.iter(limit=LIST_CAP + 1))
    ctx.emit_list(items, SINK_COLUMNS,
                  "No alert destination yet. Add one in the web app under Sinks, or with "
                  "POST /v1/sinks.", cap=LIST_CAP,
                  more="These are the first %d alert destinations; there are more. GET "
                       "/v1/sinks lists them all, page by page." % LIST_CAP)


def sinks_test(ctx: Context) -> None:
    result = ctx.client().sinks.test(ctx.args.id)
    delivered = result.get("delivered") is True
    if ctx.json:
        ctx.write(output.to_json(result))
    elif delivered:
        took = result.get("took_ms")
        ctx.write("%s%s" % (result.get("detail") or "The test message was delivered.",
                            " (%d ms)" % took if isinstance(took, (int, float)) else ""))
    if not delivered:
        raise CliError("%s %s" % (
            result.get("detail") or "The test message to %s was not delivered." % ctx.args.id,
            result.get("fix") or ""))
