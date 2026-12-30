"""Bulk backtest tools: check past data against many rules at once.

`backtest_rules` starts the check and `get_backtest` reads one that is still running.
Both go through the API's own routes (`POST /v1/rules/backtest` and
`GET /v1/rules/backtest/{id}`) as the caller, so the selection, the limits, the data
scope and the job are the ones the web app and the command line get.

The check reads and writes nothing, with one exception that the caller must ask for:
`open_alerts: true` opens real alerts for what active rules would have raised. The tool
refuses it unless the caller's role holds `alerts:write`, the route refuses it for a role
with a limited data scope, and the tool never asks for the alerts to be sent to a sink.
"""

from typing import Any, Dict

from .common import END, INDEX, START, bounded
from .registry import ToolError, tool
from .render import clip

ROUTE = "/v1/rules/backtest"
OPEN_PERMISSION = "alerts:write"
DEFAULT_WAIT = 20
MAX_WAIT = 60
DEFAULT_ROWS = 25
MAX_ROWS = 200
_SEVERITIES = ["critical", "high", "medium", "low", "info"]
_STATUSES = ["active", "staging", "paused"]
_NAMES = {"type": "array", "minItems": 1, "maxItems": 200,
          "items": {"type": "string", "minLength": 1, "maxLength": 128}}
_ROWS = {"type": "integer", "minimum": 1, "maximum": MAX_ROWS,
         "description": "Rules to list in the result, the ones that fired first. Default %d."
                        % DEFAULT_ROWS}


def _rule_line(row: Dict[str, Any]) -> Dict[str, Any]:
    """One rule of the result, without what is empty."""
    out = {"rule_id": row.get("rule_id"), "name": clip(row.get("name") or "", 120),
           "severity": row.get("severity"), "status": row.get("status"),
           "would_raise": row.get("would_raise") or 0}  # type: Dict[str, Any]
    if row.get("suppressed"):
        out["suppressed"] = row["suppressed"]
    if row.get("suppressed_is_lower_bound"):
        out["suppressed_is_lower_bound"] = True
    if row.get("would_raise"):
        out["first_at"], out["last_at"] = row.get("first_at"), row.get("last_at")
        out["groups"] = row.get("group_count") or 0
        top = [[clip(str(item.get("group_value") or "(all)"), 100), item.get("alerts") or 0]
               for item in (row.get("groups") or [])[:3]]
        if top:
            out["top_groups"] = top
    for key in ("alerts_opened", "alerts_existing", "alerts_muted", "alerts_not_opened"):
        if row.get(key):
            out[key] = row[key]
    if row.get("partial") or row.get("lower_bound"):
        out["lower_bound"] = True
    if row.get("error"):
        out["error"] = clip(str(row["error"]), 240)
    if row.get("waiting"):
        out["waiting"] = clip(str(row["waiting"]), 240)
    notes = [clip(str(note), 200) for note in (row.get("notes") or [])]
    if notes:
        out["notes"] = notes[:2]
    if len(notes) > 2:
        out["notes_not_shown"] = len(notes) - 2
    return out


def _shown(job: Dict[str, Any], limit: int) -> Dict[str, Any]:
    """A job as a tool result: progress while it runs, then the summary and the rules
    that matter (fired, failed or waiting), a bounded number of them."""
    state = job.get("state")
    out = {"job_id": job.get("id"), "state": state,
           "progress": {"rules_total": job.get("rules_total"),
                        "rules_done": job.get("rules_done"),
                        "rules_fired": job.get("rules_fired"),
                        "would_raise": job.get("would_raise")},
           "range": {"start": (job.get("request") or {}).get("start"),
                     "end": (job.get("request") or {}).get("end")}}  # type: Dict[str, Any]
    if state == "running":
        out["next"] = ("The check is still running. Call get_backtest(job_id=\"%s\") in a "
                       "few seconds for the result." % job.get("id"))
        return out
    if job.get("error"):
        error = job["error"] if isinstance(job["error"], dict) else {"message": job["error"]}
        out["error"] = clip(str(error.get("message") or error), 300)
    summary = dict(job.get("summary") or {})
    for key in ("took_ms", "start", "end", "notify", "cancelled"):
        summary.pop(key, None)
    out["summary"] = summary
    rows = job.get("rules") or []
    telling = [row for row in rows
               if row.get("would_raise") or row.get("error") or row.get("waiting")]
    out["rules"] = [_rule_line(row) for row in telling[:limit]]
    out["rules_listed"] = len(out["rules"])
    out["rules_quiet"] = len(rows) - len(telling)
    opened = bool(summary.get("open_alerts"))
    out["note"] = (("Alerts were opened for what active rules would have raised; nobody "
                    "was notified. " if opened else "Nothing was written. ")
                   + "`rules` lists the rules that would have fired, failed or are waiting "
                     "for a lookup table; the quiet ones are counted in `rules_quiet`. "
                     "`top_groups` lists [group, alerts].")
    if len(telling) > len(out["rules"]):
        out["more_rules"] = len(telling) - len(out["rules"])
    return out


@tool(
    "backtest_rules",
    title="Check past data against many rules",
    description="""Runs the backtest of every selected rule over one time range and puts
    the results side by side: which rules would have fired, how many alerts each would
    have raised, when, for which groups, and which rules failed or are waiting for a
    lookup table. Use it after old data was loaded (a backfill, a new source with
    history) to see what the rules would have raised on it, and to review a pack before
    it is activated. Select rules with `rule_ids`, `pack_ids`, `source_types` and
    `severity`; with none of them every rule of `status` (default active) is checked.
    Default range: the last 24 hours. The events are read as you, so your role's data
    scope applies. Nothing is written unless you pass `open_alerts: true`: then real
    alerts are opened for what active rules would have raised. That needs the permission
    alerts:write and a role whose data scope is not limited, and it is refused
    otherwise; nobody is notified either way. Open alerts only when a person asked for
    it. A long check answers with a `job_id`; pass it to get_backtest. Needs rules:write
    and query:run.""",
    permission=("rules:write", "query:run"),
    read_only=False,
    input_schema={
        "properties": {
            "start": START, "end": END,
            "rule_ids": dict(_NAMES, description="Only these rules, by id."),
            "pack_ids": dict(_NAMES, description="Only the rules installed from these "
                                                 "packs, for example aws-cloudtrail."),
            "source_types": dict(_NAMES, description="Only rules for these source types, "
                                                     "for example aws:cloudtrail."),
            "severity": {"type": "array", "minItems": 1, "maxItems": len(_SEVERITIES),
                         "items": {"type": "string", "enum": _SEVERITIES},
                         "description": "Only rules of these severities."},
            "status": {"type": "string", "enum": _STATUSES,
                       "description": "Which rules to check when none is named. Default "
                                      "active."},
            "index": dict(INDEX, description="Read this index instead of the ones each "
                                             "rule names, for example an index that "
                                             "holds a backfill."),
            "max_rules": {"type": "integer", "minimum": 1, "maximum": 2000,
                          "description": "Check at most this many rules. "
                                         "`summary.rules_over_limit` says how many "
                                         "were left out."},
            "open_alerts": {"type": "boolean",
                            "description": "Open real alerts for what active rules would "
                                           "have raised. Default false. Needs "
                                           "alerts:write."},
            "wait_seconds": {"type": "integer", "minimum": 0, "maximum": MAX_WAIT,
                             "description": "How long to wait for the result before "
                                            "answering with the job. Default %d."
                                            % DEFAULT_WAIT},
            "limit": _ROWS,
        },
    },
    examples=[{"start": "-7d"},
              {"start": "-30d", "pack_ids": ["aws-cloudtrail"], "severity": ["critical", "high"]},
              {"start": "2026-12-01T00:00:00Z", "end": "2026-12-08T00:00:00Z",
               "rule_ids": ["aws.iam.backdoor-user-created"], "index": "cloudtrail"}],
)
def backtest_rules(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    opening = args.get("open_alerts") is True
    if opening and not ctx.allowed(OPEN_PERMISSION):
        raise ToolError("Opening alerts needs the permission %s, which your role does not "
                        "hold. Nothing was run." % OPEN_PERMISSION, code="forbidden",
                        hint="Call the tool again without open_alerts to see what the "
                             "rules would have raised; a person can open the alerts.")
    start, end = ctx.times(args)
    body = {"start": ctx.stamp(start), "end": ctx.stamp(end),
            "wait_seconds": bounded(args.get("wait_seconds"), DEFAULT_WAIT, 0, MAX_WAIT)
            }  # type: Dict[str, Any]
    for key in ("rule_ids", "pack_ids", "source_types", "severity", "status", "index",
                "max_rules"):
        if args.get(key) is not None:
            body[key] = args[key]
    if opening:
        body["open_alerts"] = True      # never `notify`: an agent pages nobody
    job = ctx.api("POST", ROUTE, body=body)
    return _shown(job or {}, bounded(args.get("limit"), DEFAULT_ROWS, 1, MAX_ROWS))


@tool(
    "get_backtest",
    title="Read a check of past data",
    description="""Returns the progress of a check that backtest_rules started and, once
    it has ended, its result: the summary and the rules that would have fired, failed or
    are waiting for a lookup table. Use it when backtest_rules answered with state
    `running`. A check is kept for seven days; one made under another role's data scope
    is not shown. Nothing is written. Needs rules:write, like the check itself.""",
    permission=("rules:write",),
    input_schema={
        "properties": {
            "job_id": {"type": "string", "pattern": "^bt_[A-Za-z0-9]{1,64}$",
                       "description": "The job_id that backtest_rules returned."},
            "limit": _ROWS,
        },
        "required": ["job_id"],
    },
    examples=[{"job_id": "bt_1e57029b03e6cf83"}, {"job_id": "bt_1e57029b03e6cf83", "limit": 100}],
)
def get_backtest(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    job = ctx.api("GET", "%s/%s" % (ROUTE, args["job_id"]))
    return _shown(job or {}, bounded(args.get("limit"), DEFAULT_ROWS, 1, MAX_ROWS))


_MORE = "Pass a smaller limit, or select fewer rules with rule_ids, pack_ids or severity."
for _handler in (backtest_rules, get_backtest):
    _handler.lists = ("rules",)  # type: ignore[attr-defined]
    _handler.more = _MORE  # type: ignore[attr-defined]
