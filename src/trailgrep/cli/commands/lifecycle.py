"""Data lifecycle from the terminal: retention, legal hold, deleting matching events and
the ingest budget.

    trailgrep index retention <index> [--days N | --forever]
    trailgrep index hold <index> --reason TEXT [--reference TEXT] [--until DATE]
    trailgrep index release <index> --reason TEXT
    trailgrep index holds
    trailgrep index delete-events <index> --query FILTER [--start T] [--end T] [--dry-run]
    trailgrep index deletions <index> [--id ID]
    trailgrep usage budget show | set | clear

Each is one route of `trailgrep.api.routes.lifecycle` (retention is `PATCH /v1/indexes/
{name}`). What cannot be undone asks first: on a terminal for the index name, in a
script for `--yes`.
"""

import datetime
import re
from typing import Any, Dict, List, Optional

from .. import output
from ..context import Context, interactive
from ..errors import CliError, UsageError
from ..parser import group, leaf
from ..times import TIME_HELP, resolve_time

ON_EXCEED = ("notify", "pause")
_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


def register_index(index: Any, common: Any) -> None:
    """Add the lifecycle commands to the `index` group."""
    retention = leaf(index, common, "retention", index_retention,
                     "Show or set how long an index keeps its events",
                     epilog="Without --days or --forever the command shows the retention. "
                            "A shorter period removes the events that are older, which "
                            "cannot be undone, so it asks first.")
    retention.add_argument("name", help="the name of the index")
    retention.add_argument("--days", type=int, metavar="N",
                           help="keep events for this many days")
    retention.add_argument("--forever", action="store_true", help="keep events for ever")
    retention.add_argument("--yes", action="store_true",
                           help="do not ask before a shorter period removes events")

    hold = leaf(index, common, "hold", index_hold,
                "Put an index under legal hold: nothing in it is removed or deleted",
                epilog="While the hold is on, retention removes nothing and the index and "
                       "its events cannot be deleted. It does not end by itself.")
    hold.add_argument("name", help="the name of the index")
    hold.add_argument("--reason", required=True, metavar="TEXT",
                      help="why, in a sentence, for the audit log")
    hold.add_argument("--reference", metavar="TEXT", help="a case or matter number")
    hold.add_argument("--until", metavar="DATE",
                      help="a date to review the hold on, for example 2027-06-30 (or a "
                           "time, as --start takes it); the hold stays on after it")

    release = leaf(index, common, "release", index_release, "Release the legal hold of an index",
                   epilog="The retention period applies again, so events older than it "
                          "are removed.")
    release.add_argument("name", help="the name of the index")
    release.add_argument("--reason", required=True, metavar="TEXT",
                         help="why, in a sentence, for the audit log")

    leaf(index, common, "holds", index_holds, "List the indexes under legal hold")

    delete = leaf(index, common, "delete-events", index_delete_events,
                  "Delete the events of an index that match a filter. This cannot be undone",
                  epilog="The command first counts the matching events and shows five of "
                         "them. --dry-run stops there. A deletion hides the events from "
                         "every query at once; the search engine removes them from storage "
                         "later, when it next rewrites the splits that hold them.")
    delete.add_argument("name", help="the name of the index")
    delete.add_argument("--query", required=True, metavar="FILTER",
                        help="which events: a filter with no stages, for example "
                             "'user.email=\"alice@example.com\"'")
    delete.add_argument("--start", metavar="TIME",
                        help="start of the time range, or all: %s" % TIME_HELP)
    delete.add_argument("--end", metavar="TIME", help="end of the time range (default now)")
    delete.add_argument("--reason", metavar="TEXT",
                        help="why, in a sentence, for the audit log; needed to delete")
    delete.add_argument("--dry-run", action="store_true",
                        help="count the matching events and delete nothing")
    delete.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    deletions = leaf(index, common, "deletions", index_deletions,
                     "List the deletions of an index and whether the engine has applied them")
    deletions.add_argument("name", help="the name of the index")
    deletions.add_argument("--id", metavar="ID", help="show this deletion only")


def register_usage(usage: Any, common: Any) -> None:
    """Add `budget` to the `usage` group."""
    budget = group(usage, common, "budget", "The ingest budget of a calendar month")
    leaf(budget, common, "show", budget_show,
         "Show the budget, what was ingested this month and the projection")
    change = leaf(budget, common, "set", budget_set, "Set or change the ingest budget",
                  epilog="What you leave out keeps its value. `pause` pauses every "
                         "connection when the budget is reached, until the month ends or "
                         "the budget is raised.")
    change.add_argument("--monthly-gb", type=float, metavar="N",
                        help="the ceiling in GB for a calendar month (UTC)")
    change.add_argument("--warn-at", metavar="FRACTIONS",
                        help="fractions of the budget to announce, for example 0.5,0.8,1.0")
    change.add_argument("--on-exceed", choices=ON_EXCEED,
                        help="what happens when the budget is reached (default notify)")
    change.add_argument("--sink", metavar="ID",
                        help="the alert destination that is told; none to tell nobody")
    change.add_argument("--cap", action="append", metavar="CONNECTION=GB",
                        help="pause this connection for the rest of the UTC day after "
                             "this many GB; repeat for more, CONNECTION=none removes one")
    leaf(budget, common, "clear", budget_clear, "Remove the ingest budget")


# -- retention ---------------------------------------------------------------------------


def hold_text(hold: Any) -> str:
    """The legal hold of an index in words: `no`, or `yes` with who placed it and when."""
    if hold is True:
        return "yes"
    if not isinstance(hold, dict) or not hold.get("on"):
        return "no"
    parts = ["since %s" % output.short_time(hold.get("at"))]
    if hold.get("by"):
        parts.append("by %s" % hold["by"])
    if hold.get("reference"):
        parts.append("reference %s" % hold["reference"])
    if hold.get("until"):
        parts.append("review on %s" % output.short_time(hold["until"]))
    return "yes, " + ", ".join(parts)


def _days(value: Any) -> str:
    return "%s days" % value if value else "kept for ever"


def _retention_pairs(found: Dict[str, Any]) -> List[Any]:
    engine = found.get("retention_engine_days")
    return [
        ("index", found.get("name")), ("retention", _days(found.get("retention_days"))),
        ("in the engine", None if found.get("retention_applied") is None
         else (_days(engine) if found.get("retention_applied") else "not applied yet")),
        ("applied", output.short_time(found.get("retention_applied_at"))),
        ("legal hold", hold_text(found.get("legal_hold"))),
    ]


def index_retention(ctx: Context) -> None:
    from trailgrep.sdk import ApiError
    args = ctx.args
    if args.days is not None and args.forever:
        raise UsageError("Give --days N or --forever, not both.")
    if args.days is not None and args.days < 1:
        raise UsageError("--days must be 1 or more. Use --forever to keep events for ever.")
    client = ctx.client()
    if args.days is None and not args.forever:
        found = client.indexes.get(args.name)
        ctx.emit_record(found, _retention_pairs(found))
        return
    wanted = None if args.forever else args.days
    try:
        found = client.indexes.update(args.name, retention_days=wanted)
    except ApiError as err:
        if err.code != "confirm_required":
            raise
        # A shorter period: the engine removes what is older, and that cannot be undone.
        if not args.yes:
            if not interactive(ctx.stdin):
                raise UsageError("%s Pass --yes to go ahead."
                                 % output.one_line(err.message).split(" Send `confirm`")[0])
            if not ctx.confirm("%s Type the index name to confirm:"
                               % output.one_line(err.message).split(" Send `confirm`")[0],
                               args.name):
                raise CliError("Nothing was changed: the name did not match.")
        found = client.indexes.update(args.name, retention_days=wanted, confirm=args.name)
    ctx.emit(found, "The index %s keeps its events %s."
             % (found.get("name", args.name),
                "for %s" % _days(found.get("retention_days"))
                if found.get("retention_days") else "for ever"))
    if isinstance(found.get("legal_hold"), dict) and found["legal_hold"].get("on"):
        ctx.note("The index is under legal hold, so nothing is removed until the hold is "
                 "released.")


# -- legal hold --------------------------------------------------------------------------


def _review_date(value: Optional[str], now: float) -> Optional[str]:
    """`--until` as RFC 3339: a date such as 2027-06-30 is the start of that day (UTC);
    anything else is read as the other time options are."""
    text = (value or "").strip()
    if not _DATE.match(text):
        return resolve_time(value, now, "--until")
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        raise UsageError("--until: %r is not a date of the calendar. Write a date such as "
                         "2027-06-30." % text)
    return "%sT00:00:00Z" % text


def index_hold(ctx: Context) -> None:
    args = ctx.args
    until = _review_date(args.until, ctx.now)
    found = ctx.client().indexes.place_legal_hold(args.name, args.reason,
                                                  reference=args.reference, until=until)
    hold = found.get("legal_hold") or {}
    ctx.emit(found, "The index %s is under legal hold%s. Nothing in it is removed or can "
                    "be deleted until the hold is released."
             % (found.get("name", args.name),
                ", to review on %s" % output.short_time(hold["until"])
                if hold.get("until") else ""))


def index_release(ctx: Context) -> None:
    args = ctx.args
    found = ctx.client().indexes.release_legal_hold(args.name, args.reason)
    days = (found.get("retention") or {}).get("days")
    ctx.emit(found, "Released the legal hold of %s. %s"
             % (found.get("name", args.name),
                "Events older than %s days are removed again." % days if days
                else "It keeps its events for ever."))


HOLD_COLUMNS = [
    ("index", "name"),
    ("since", lambda row: output.short_time((row.get("legal_hold") or {}).get("at"))),
    ("by", lambda row: (row.get("legal_hold") or {}).get("by")),
    ("reference", lambda row: (row.get("legal_hold") or {}).get("reference")),
    ("review on", lambda row: output.short_time((row.get("legal_hold") or {}).get("until"))),
    ("reason", lambda row: (row.get("legal_hold") or {}).get("reason")),
]


def index_holds(ctx: Context) -> None:
    held = [item for item in ctx.client().indexes.iter()
            if isinstance(item.get("legal_hold"), dict) and item["legal_hold"].get("on")]
    ctx.emit_list(held, HOLD_COLUMNS, "No index is under legal hold.")


# -- deleting events ---------------------------------------------------------------------


def _copies(copies: Any) -> Optional[str]:
    """What stays behind in alerts and cases, in words."""
    if not isinstance(copies, dict):
        return None
    kept = ["%s %s" % (copies[name], name) for name in ("alerts", "detections", "cases")
            if copies.get(name)]
    if not kept:
        return None
    return ("Copies of matching events are kept in %s; deleting the events does not "
            "remove them%s." % (", ".join(kept), "" if copies.get("complete", True)
                                else " (not every event was checked, so there may be more)"))


def index_delete_events(ctx: Context) -> None:
    args = ctx.args
    if not args.dry_run and not (args.reason or "").strip():
        raise UsageError("A deletion needs --reason TEXT for the audit log. Use --dry-run "
                         "to count the matching events only.")
    start = resolve_time(args.start, ctx.now, "--start", allow_all=True)
    end = resolve_time(args.end, ctx.now, "--end")
    client = ctx.client()
    preview = client.indexes.delete_events(args.name, args.query, start=start, end=end)
    count = int(preview.get("count") or 0)
    if args.dry_run:
        if ctx.json:
            ctx.write(output.to_json(preview))
        else:
            _show_preview(ctx, preview, count)
            ctx.write("Nothing was deleted (--dry-run).")
        return
    if not ctx.json:
        _show_preview(ctx, preview, count)
    if count == 0:
        if ctx.json:
            ctx.write(output.to_json(preview))
        else:
            ctx.write("Nothing was deleted: no event matches.")
        return
    if not args.yes:
        if not interactive(ctx.stdin):
            raise UsageError("Deleting %d event%s from %s cannot be undone. Pass --yes to "
                             "delete them." % (count, "" if count == 1 else "s", args.name))
        if not ctx.confirm("Delete these %d event%s from %s? This cannot be undone. Type "
                           "the index name to confirm:"
                           % (count, "" if count == 1 else "s", args.name), args.name):
            raise CliError("Nothing was deleted: the name did not match.")
    done = client.indexes.delete_events(args.name, args.query, start=preview.get("start"),
                                        end=preview.get("end"), reason=args.reason.strip(),
                                        dry_run=False, confirm=count)
    ctx.emit(done, "Deleted %s event%s from %s: request %s (%s).\nThe events are hidden "
                   "from every query now. The search engine removes them from storage "
                   "when it next rewrites the splits that hold them; until then the "
                   "request is pending.\nFollow it with: trailgrep index deletions %s --id %s"
             % (done.get("count", count), "" if done.get("count", count) == 1 else "s",
                done.get("index", args.name), done.get("id"), done.get("state"),
                done.get("index", args.name), done.get("id")))


def _show_preview(ctx: Context, preview: Dict[str, Any], count: int) -> None:
    end = output.short_time(preview.get("end"))
    ctx.write("%d event%s of %s match%s %s %s."
              % (count, "" if count == 1 else "s", preview.get("index"),
                 "es" if count == 1 else "", preview.get("query"),
                 "between %s and %s" % (output.short_time(preview["start"]), end)
                 if preview.get("start") else "up to %s" % end))
    samples = [event for event in preview.get("samples") or [] if isinstance(event, dict)]
    if samples:
        ctx.write("")
        ctx.write(output.table([output.flatten(event) for event in samples],
                               [(name, name) for name in output.event_columns(samples)]))
        ctx.write("")
    if preview.get("already_pending"):
        ctx.note("%s of them are already hidden by a deletion that is pending."
                 % preview["already_pending"])
    kept = _copies(preview.get("copies"))
    if kept:
        ctx.note(kept)


DELETION_COLUMNS = [
    ("id", "id"), ("state", "state"), ("events", "count"), ("query", "query"),
    ("from", lambda row: output.short_time(row.get("start"))),
    ("to", lambda row: output.short_time(row.get("end"))),
    ("by", "created_by"),
    ("requested", lambda row: output.short_time(row.get("created_at"))),
    ("applied", lambda row: output.short_time(row.get("applied_at"))),
]


def index_deletions(ctx: Context) -> None:
    args = ctx.args
    items = [item for item in (ctx.client().indexes.deletions(args.name) or {}).get("items")
             or [] if isinstance(item, dict)]
    if not args.id:
        ctx.emit_list(items, DELETION_COLUMNS,
                      "Nothing was deleted from %s." % args.name)
        return
    found = [item for item in items if item.get("id") == args.id]
    if not found:
        raise CliError("The index %s has no deletion with the id %s. `trailgrep index "
                       "deletions %s` lists them." % (args.name, args.id, args.name))
    one = found[0]
    ctx.emit_record(one, [
        ("id", one.get("id")), ("index", one.get("index")), ("state", one.get("state")),
        ("events", one.get("count")), ("query", one.get("query")),
        ("from", output.short_time(one.get("start"))),
        ("to", output.short_time(one.get("end"))), ("reason", one.get("reason")),
        ("requested", "%s by %s" % (output.short_time(one.get("created_at")),
                                    one.get("created_by"))),
        ("applied", output.short_time(one.get("applied_at"))),
        ("engine passes", one.get("rounds")), ("note", one.get("note")),
    ])
    if one.get("state") == "pending":
        ctx.note("Pending: the events are hidden from every query, and the search engine "
                 "has not yet removed them from storage.")


# -- the ingest budget -------------------------------------------------------------------


def _gb(value: Any) -> Optional[str]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return "%s GB" % format(value, ",.2f")


def _show_budget(ctx: Context, found: Dict[str, Any], lead: Optional[str] = None) -> None:
    if ctx.json:
        ctx.write(output.to_json(found))
        return
    if lead:
        ctx.write(lead)
    budget = found.get("budget") if isinstance(found.get("budget"), dict) else None
    used = found.get("used_fraction")
    ctx.write(output.record([
        ("budget", "%s a month" % _gb(budget.get("monthly_gb")) if budget
         and budget.get("monthly_gb") else "none"),
        ("month", found.get("month")),
        ("ingested so far", _gb(found.get("month_to_date_gb"))),
        ("projected for the month", _gb(found.get("projected_gb"))),
        ("used", "%d%%" % round(used * 100) if isinstance(used, (int, float))
         and not isinstance(used, bool) else None),
        ("state", found.get("state")),
        ("when reached", ({"notify": "tell people", "pause": "pause every connection"}
                          .get(budget.get("on_exceed"), budget.get("on_exceed")))
         if budget else None),
        ("told", budget.get("budget_sink_id") if budget else None),
        ("paused connections", found.get("paused_connections") or None),
    ]))
    thresholds = [row for row in found.get("thresholds") or [] if isinstance(row, dict)]
    if thresholds:
        ctx.write("")
        ctx.write(output.table(thresholds, [
            ("warn at", lambda row: "%d%%" % round(float(row.get("at") or 0) * 100)),
            ("gb", lambda row: _gb(row.get("gb"))),
            ("reached", lambda row: output.short_time(row.get("crossed_at"))
             if row.get("crossed") else "no")]))
    caps = [row for row in found.get("connection_caps") or [] if isinstance(row, dict)]
    if caps:
        ctx.write("")
        ctx.write(output.table(caps, [(name.replace("_", " "), name) for name in caps[0]
                                      if not isinstance(caps[0][name], (dict, list))]))
    if found.get("pause_unavailable"):
        ctx.note("Connections cannot be paused on this server, so `pause` only tells "
                 "people.")


def budget_show(ctx: Context) -> None:
    _show_budget(ctx, ctx.client().usage.budget())


def _fractions(text: str) -> List[float]:
    try:
        found = [float(part) for part in text.split(",") if part.strip()]
    except ValueError:
        found = []
    if not found or any(not 0 < value <= 10 for value in found):
        raise UsageError("--warn-at: %r is not a list of fractions of the budget, for "
                         "example 0.5,0.8,1.0." % text)
    return found


def _caps(current: Any, given: List[str]) -> List[Dict[str, Any]]:
    caps = {str(row.get("connection_id")): row.get("daily_gb")
            for row in current or [] if isinstance(row, dict)}
    for item in given:
        name, sep, amount = item.partition("=")
        if not sep or not name.strip():
            raise UsageError("--cap: write CONNECTION=GB, for example con_01ABC=5, or "
                             "CONNECTION=none to remove a cap.")
        if amount.strip().lower() == "none":
            caps.pop(name.strip(), None)
            continue
        try:
            caps[name.strip()] = float(amount)
        except ValueError:
            raise UsageError("--cap: %r is not a number of GB a day." % amount)
    return [{"connection_id": name, "daily_gb": amount} for name, amount in caps.items()]


def _save_budget(client: Any, shown: Dict[str, Any], monthly: Any, **parts: Any) -> Any:
    """Save the budget that was made from `shown`, the view this command read. The
    version the view gave goes back with it: the server replaces the whole budget, so
    without it the parts this command only read would be written over what someone
    else saved in between."""
    from trailgrep.sdk import ApiError
    version = shown.get("version")
    if isinstance(version, int) and not isinstance(version, bool):
        parts["version"] = version
    try:
        return client.usage.set_budget(monthly, **parts)
    except ApiError as err:
        if err.code != "version_conflict":
            raise
        raise CliError("Someone else changed the ingest budget after this command read "
                       "it, so nothing was saved. Run the command again.")


def budget_set(ctx: Context) -> None:
    args = ctx.args
    if args.monthly_gb is None and args.warn_at is None and args.on_exceed is None \
            and args.sink is None and not args.cap:
        raise UsageError("Say what to set: --monthly-gb N, --warn-at, --on-exceed, --sink "
                         "or --cap. `trailgrep usage budget clear` removes the budget.")
    if args.monthly_gb is not None and not args.monthly_gb > 0:
        raise UsageError("--monthly-gb must be more than 0. `trailgrep usage budget clear` "
                         "removes the budget.")
    client = ctx.client()
    shown = client.usage.budget()
    now = shown.get("budget") or {}
    monthly = args.monthly_gb if args.monthly_gb is not None else now.get("monthly_gb")
    if monthly is None and (args.warn_at is not None or args.on_exceed is not None):
        raise UsageError("There is no budget yet: give --monthly-gb N as well.")
    sink = now.get("budget_sink_id")
    if args.sink is not None:
        sink = None if args.sink.strip().lower() == "none" else args.sink.strip()
    found = _save_budget(
        client, shown, monthly, warn_at=_fractions(args.warn_at) if args.warn_at is not None
        else now.get("warn_at"),
        on_exceed=args.on_exceed or now.get("on_exceed"), budget_sink_id=sink,
        connection_caps=_caps(now.get("connection_caps"), args.cap or [])
        if args.cap or now.get("connection_caps") else None)
    _show_budget(ctx, found, "Saved the ingest budget.")


def budget_clear(ctx: Context) -> None:
    client = ctx.client()
    shown = client.usage.budget()
    now = shown.get("budget") or {}
    caps = now.get("connection_caps") or None
    found = _save_budget(client, shown, None, connection_caps=caps)
    _show_budget(ctx, found, "Removed the ingest budget%s."
                 % (". The caps of single connections stay" if caps else ""))
