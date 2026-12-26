"""`rules backtest-all`: check past data against many rules at once.

A rule sees events as they arrive. Events that are loaded later with old times (a
backfill, a new source with history) are never seen by it. This command runs the backtest
of every selected rule over one range and prints the rules that would have fired.
"""

from typing import Any, Dict, List, Optional

from .. import output
from ..context import Context, interactive
from ..errors import CliError, UsageError
from ..parser import leaf
from ..times import TIME_HELP, epoch_of, resolve_time

SEVERITIES = ("info", "low", "medium", "high", "critical")
RULE_STATUSES = ("active", "staging", "paused")
POLL_SECONDS = 2.0
SERVER_WAIT = 20.0          # the longest the first request is left to wait for the result
DEFAULT_WAIT = 600.0
SELECTION = ("rule", "pack", "source_type", "severity", "status", "index", "max_rules", "step")


def register(rules: Any, common: Any) -> None:
    """Add the command to the `rules` group."""
    every = leaf(rules, common, "backtest-all", rules_backtest_all,
                 "Check past data against many rules and list the ones that would have fired",
                 epilog="With no selection, every active rule is checked. Nothing is "
                        "written unless --open-alerts is given. Exit status 1 when the "
                        "check failed or did not finish within --wait.")
    every.add_argument("--start", default="-7d", metavar="TIME",
                       help="start of the range (default -7d): %s" % TIME_HELP)
    every.add_argument("--end", default="now", metavar="TIME",
                       help="end of the range (default now)")
    every.add_argument("--rule", action="append", metavar="ID",
                       help="check this rule; repeat for more")
    every.add_argument("--pack", action="append", metavar="ID",
                       help="check the rules installed from this pack; repeat for more")
    every.add_argument("--source-type", action="append", metavar="TYPE",
                       help="check the rules for this source type, for example "
                            "aws:cloudtrail; repeat for more")
    every.add_argument("--severity", action="append", choices=SEVERITIES,
                       help="check the rules of this severity; repeat for more")
    every.add_argument("--status", choices=RULE_STATUSES,
                       help="which rules to check when none is named (default active)")
    every.add_argument("--index", metavar="NAME",
                       help="read this index instead of the ones each rule names, for "
                            "example the index that holds a backfill")
    every.add_argument("--max-rules", type=int, metavar="N",
                       help="check at most this many rules; a note says how many were "
                            "left out")
    every.add_argument("--step", metavar="DURATION",
                       help="evaluate this often, for example 15m, instead of each rule's "
                            "own interval")
    every.add_argument("--open-alerts", action="store_true",
                       help="open real alerts for what active rules would have raised; "
                            "needs alerts:write and a role whose data scope is not limited")
    every.add_argument("--notify", action="store_true",
                       help="with --open-alerts, also send the opened alerts to the sinks")
    every.add_argument("--yes", action="store_true",
                       help="with --open-alerts, do not ask for confirmation")
    every.add_argument("--wait", type=float, default=DEFAULT_WAIT, metavar="SECONDS",
                       help="how long to wait for the result (default %d); 0 starts the "
                            "check on the server and prints its id" % DEFAULT_WAIT)
    every.add_argument("--job", metavar="ID",
                       help="show a check that was started earlier, instead of starting one")
    every.add_argument("--cancel", action="store_true",
                       help="with --job, stop that check")
    every.add_argument("--list", action="store_true",
                       help="list the checks that are kept, newest first, instead of "
                            "starting one")
    every.add_argument("--all", action="store_true",
                       help="list every rule that was checked, also the quiet ones")


def _plural(count: int, word: str) -> str:
    return "%d %s%s" % (count, word, "" if count == 1 else "s")


def _names(values: Optional[List[str]]) -> Optional[List[str]]:
    """Repeated and comma-separated option values as one list."""
    found = []  # type: List[str]
    for value in values or []:
        for name in str(value).split(","):
            if name.strip() and name.strip() not in found:
                found.append(name.strip())
    return found or None


def _start(ctx: Context) -> Dict[str, Any]:
    """Check the options, ask before opening alerts, and start the check."""
    args = ctx.args
    start = resolve_time(args.start, ctx.now, "--start")
    end = resolve_time(args.end, ctx.now, "--end")
    first = epoch_of(args.start, ctx.now, "--start")
    last = epoch_of(args.end, ctx.now, "--end")
    if first is not None and last is not None and first >= last:
        raise UsageError("--start must be before --end.")
    if args.max_rules is not None and args.max_rules < 1:
        raise UsageError("--max-rules must be 1 or more.")
    if args.notify and not args.open_alerts:
        raise UsageError("--notify goes with --open-alerts: without it no alert is opened, "
                         "so there is nothing to send.")
    if args.wait == 0 and not ctx.remote:
        raise UsageError("On a data directory the check runs inside this command, so it "
                         "cannot be left running. Give --wait a number of seconds, or use "
                         "--api-url to run the check on a server.")
    if args.open_alerts and not args.yes:
        if not interactive(ctx.stdin):
            raise UsageError("--open-alerts opens real alerts for what the selected active "
                             "rules would have raised%s. Pass --yes to go ahead."
                             % (" and sends them to the sinks" if args.notify else ""))
        if not ctx.confirm("Open real alerts for what the selected active rules would have "
                           "raised between %s and %s%s? Type yes to go ahead:"
                           % (output.short_time(start), output.short_time(end),
                              ", and send them to the sinks" if args.notify else ""), "yes"):
            raise CliError("Nothing was run: the answer was not yes.")
    return ctx.client().rules.backtest_all(
        start, end, rule_ids=_names(args.rule), pack_ids=_names(args.pack),
        source_types=_names(args.source_type), severity=_names(args.severity),
        status=args.status, index=args.index, max_rules=args.max_rules, step=args.step,
        open_alerts=args.open_alerts, notify=args.notify,
        wait_seconds=min(args.wait, SERVER_WAIT), background=True if args.wait == 0 else None)


def _wait(ctx: Context, job: Dict[str, Any]) -> Dict[str, Any]:
    """Ask for a running check every two seconds until it has ended or --wait is over."""
    client = ctx.client()
    waited = min(ctx.args.wait, SERVER_WAIT) if not ctx.args.job else 0.0
    while job.get("state") == "running" and waited < ctx.args.wait:
        ctx.deps.sleep(POLL_SECONDS)
        waited += POLL_SECONDS
        job = client.rules.backtest_job(str(job.get("id")))
    if job.get("state") == "running" and not ctx.remote:
        # The check lives in this process: leaving would end it without a result.
        job = client.rules.cancel_backtest(str(job.get("id")))
        raise CliError("The check did not finish within %d seconds and was stopped after "
                       "%s of %s rules. Give a longer --wait, a shorter range or fewer rules."
                       % (int(ctx.args.wait), job.get("rules_done", 0),
                          job.get("rules_total", 0)))
    return job


def _remark(row: Dict[str, Any]) -> Optional[str]:
    """What there is to say about one rule's line."""
    if row.get("error"):
        return "failed: %s" % output.one_line(row["error"])
    if row.get("waiting"):
        return "not checked: %s" % output.one_line(row["waiting"])
    parts = []  # type: List[str]
    if row.get("alerts_opened") or row.get("alerts_existing"):
        parts.append("%d opened, %d already there" % (int(row.get("alerts_opened") or 0),
                                                      int(row.get("alerts_existing") or 0)))
    if row.get("partial") or row.get("lower_bound"):
        parts.append("at least: a read limit was reached")
    return "; ".join(parts) or None


RULE_COLUMNS = [
    ("rule", "rule_id"), ("severity", "severity"), ("status", "status"),
    ("alerts", "would_raise"), ("suppressed", "suppressed"), ("groups", "group_count"),
    ("first", lambda row: output.short_time(row.get("first_at"))),
    ("last", lambda row: output.short_time(row.get("last_at"))),
    ("note", _remark),
]


def _show(ctx: Context, job: Dict[str, Any]) -> None:
    summary = job.get("summary") or {}
    asked = job.get("request") or {}
    rows = [row for row in job.get("rules") or [] if isinstance(row, dict)]
    shown = rows if ctx.args.all else [
        row for row in rows if row.get("would_raise") or row.get("error") or row.get("waiting")]
    fired = int(summary.get("rules_fired") or 0)
    ctx.write("Checked %s from %s to %s: %s would have raised %s."
              % (_plural(int(summary.get("rules_run") or len(rows)), "rule"),
                 output.short_time(asked.get("start")), output.short_time(asked.get("end")),
                 fired, _plural(int(summary.get("would_raise") or 0), "alert")))
    if shown:
        ctx.write("")
        ctx.write(output.table(shown, RULE_COLUMNS, None))
    elif rows:
        ctx.write("No rule would have fired. Pass --all to list the rules that were checked.")
    else:
        ctx.write("No rule matches the selection. `trailgrep rules list` shows the stored rules.")
    if summary.get("open_alerts"):
        ctx.write("")
        ctx.write("Opened %s (%d already existed, %d muted, %d not opened)."
                  % (_plural(int(summary.get("alerts_opened") or 0), "alert"),
                     int(summary.get("alerts_existing") or 0),
                     int(summary.get("alerts_muted") or 0),
                     int(summary.get("alerts_not_opened") or 0)))
    if summary.get("rules_failed"):
        ctx.note("%s could not be checked; the note column says why."
                 % _plural(int(summary["rules_failed"]), "rule"))
    if summary.get("rules_waiting"):
        ctx.note("%s not checked because a lookup table it reads is missing or empty."
                 % (_plural(int(summary["rules_waiting"]), "rule")
                    + (" was" if int(summary["rules_waiting"]) == 1 else " were")))
    if summary.get("partial"):
        ctx.note("A read limit was reached for some rules, so their counts are a lower "
                 "bound. Use a shorter range.")
    if summary.get("unknown_rule_ids"):
        ctx.note("No rule has the id %s." % ", ".join(summary["unknown_rule_ids"]))
    if summary.get("rules_over_limit"):
        ctx.note("%s left out by --max-rules." % (
            _plural(int(summary["rules_over_limit"]), "rule")
            + (" was" if int(summary["rules_over_limit"]) == 1 else " were")))


JOB_COLUMNS = [
    ("id", "id"), ("state", "state"),
    ("started", lambda row: output.short_time(row.get("started_at"))),
    ("by", "started_by"),
    ("range", lambda row: "%s to %s" % (
        output.short_time((row.get("request") or {}).get("start")),
        output.short_time((row.get("request") or {}).get("end")))),
    ("rules", lambda row: "%s of %s" % (row.get("rules_done", 0), row.get("rules_total", 0))),
    ("fired", "rules_fired"), ("alerts", "would_raise"),
    ("opened alerts", lambda row: "yes" if (row.get("request") or {}).get("open_alerts")
     else "no"),
]


def _no_selection(args: Any, option: str, what: str) -> None:
    given = [name for name in SELECTION if getattr(args, name) is not None]
    given += [name for name in ("open_alerts", "notify") if getattr(args, name)]
    if given:
        raise UsageError("%s %s, so it takes no selection and opens nothing. Leave out %s."
                         % (option, what,
                            ", ".join("--" + name.replace("_", "-") for name in given)))


def rules_backtest_all(ctx: Context) -> None:
    args = ctx.args
    if args.wait < 0:
        raise UsageError("--wait must be 0 or more seconds.")
    if args.cancel and not args.job:
        raise UsageError("--cancel stops a check that is running: name it with --job ID.")
    if args.list:
        if args.job:
            raise UsageError("--list shows every kept check and --job shows one: give one "
                             "of the two.")
        _no_selection(args, "--list", "shows the checks that were started earlier")
        found = ctx.client().rules.backtest_jobs() or {}
        ctx.emit_list(found.get("items") or [], JOB_COLUMNS,
                      "No check is kept. Start one with: trailgrep rules backtest-all "
                      "--start -7d",
                      extra={"kept": found.get("kept"), "kept_days": found.get("kept_days")})
        return
    if args.job:
        _no_selection(args, "--job", "shows a check that was started earlier")
        client = ctx.client()
        job = client.rules.cancel_backtest(args.job) if args.cancel \
            else client.rules.backtest_job(args.job)
        if job.get("state") != "running":
            job = client.rules.backtest_job(args.job)   # a cancel answers without the rows
    else:
        job = _start(ctx)
    job = _wait(ctx, job)
    state = job.get("state")
    if ctx.json:
        ctx.write(output.to_json(job))
    elif state == "running":
        ctx.write("The check %s is running: %s of %s rules done, %s would have fired so far."
                  % (job.get("id"), job.get("rules_done", 0), job.get("rules_total", 0),
                     job.get("rules_fired", 0)))
    elif state != "failed":
        _show(ctx, job)
    if state == "running":
        ctx.note("Read the result later with: trailgrep rules backtest-all --job %s"
                 % job.get("id"))
        if args.wait > 0 and not args.job:
            raise CliError("The check %s did not finish within %d seconds. It is still "
                           "running on the server." % (job.get("id"), int(args.wait)))
    elif state == "failed":
        error = job.get("error") if isinstance(job.get("error"), dict) else {}
        raise CliError("The check %s failed: %s" % (
            job.get("id"), output.one_line(error.get("message") or job.get("error")
                                           or "no reason was recorded")))
    elif state == "cancelled":
        ctx.note("The check was stopped after %s of %s rules."
                 % (job.get("rules_done", 0), job.get("rules_total", 0)))
