"""`index`, `query`, `fields` and `export` (`tail` is in `tail.py`)."""

import csv
import io
import os
from typing import Any, Dict, Optional

from .. import output
from ..context import Context, interactive
from ..errors import CliError, UsageError
from ..parser import group, leaf
from ..times import TIME_HELP, epoch_of, resolve_time

PROFILES = ("full", "lean", "compact", "slim")
FORMATS = ("table", "json", "csv")


def register(commands: Any, common: Any) -> None:
    index = group(commands, common, "index", "Manage indexes")
    leaf(index, common, "list", index_list, "List the indexes with their size and time span")
    create = leaf(index, common, "create", index_create, "Create an index")
    create.add_argument("name", help="lower-case letters, digits and hyphens")
    create.add_argument("--profile", choices=PROFILES, default="lean",
                        help="what gets indexed: full indexes the tokens of every field; "
                             "lean, compact and slim are each smaller and answer fewer "
                             "queries without a row check (default lean)")
    create.add_argument("--retention-days", type=int, metavar="N",
                        help="delete events older than this many days (default: keep them)")
    create.add_argument("--description", metavar="TEXT", help="what the index is for")
    describe = leaf(index, common, "describe", index_describe,
                    "Show one index: events, size, time span, retention, source types")
    describe.add_argument("name", help="the name of the index")
    delete = leaf(index, common, "delete", index_delete,
                  "Delete an index and every event in it. This cannot be undone")
    delete.add_argument("name", help="the name of the index")
    delete.add_argument("--yes", action="store_true",
                        help="do not ask for confirmation")
    from . import lifecycle
    lifecycle.register_index(index, common)     # retention, legal hold, deleting events

    query = leaf(commands, common, "query", run_query, "Run a query",
                 epilog="Pass - as the query to read it from standard input.")
    query.add_argument("text", metavar="query", help="the query text, in quotes")
    _range(query, everything=True)
    _index(query)
    query.add_argument("--limit", type=int, default=100, metavar="N",
                       help="the most events to return (default 100)")
    query.add_argument("--max-scan", type=int, metavar="N",
                       help="the most events the query may read")
    query.add_argument("--format", choices=FORMATS, default=None,
                       help="the output format: table (default), json or csv")

    fields = leaf(commands, common, "fields", run_fields,
                  "Show the most common fields in an index")
    fields.add_argument("index", help="the name of the index")
    _range(fields)
    fields.add_argument("--sample", type=int, metavar="N",
                        help="how many of the newest events to look at (default 1000)")
    fields.add_argument("--top", type=int, default=3, metavar="N",
                        help="how many values to show per field (default 3)")

    export = leaf(commands, common, "export", run_export, "Write a query result to a file",
                  epilog="The file is written whole or not at all. Use --out - for "
                         "standard output.")
    export.add_argument("text", metavar="query", help="the query text, in quotes")
    export.add_argument("--out", required=True, metavar="FILE",
                        help="the file to write, or - for standard output")
    _range(export, everything=True)
    _index(export)
    export.add_argument("--format", choices=("csv", "jsonl"), default=None,
                        help="the file format: csv or jsonl (default: by the file name, "
                             "else csv)")
    export.add_argument("--fields", metavar="A,B",
                        help="the event fields to write, in order (default: all)")
    export.add_argument("--limit", type=int, metavar="N",
                        help="the most rows to write (default: the server's export cap)")
    from . import tail
    tail.register_tail(commands, common, _index)     # follow events as they arrive


def _range(parser: Any, everything: bool = False) -> None:
    parser.add_argument("--start", default="-1h", metavar="TIME",
                        help="start of the time range (default -1h): %s%s" % (
                            TIME_HELP, "; or all, from the first event" if everything else ""))
    parser.add_argument("--end", default="now", metavar="TIME",
                        help="end of the time range (default now)")


def _index(parser: Any) -> None:
    parser.add_argument("--index", action="append", metavar="NAME", default=None,
                        help="search this index only: a name or a pattern such as aws-*; "
                             "repeat it or separate names with commas (default: the "
                             "indexes the query names, else every index you may read)")


def _indexes(ctx: Context) -> Any:
    """The `--index` values as the API takes them: a list of names, or None."""
    names = []  # type: list
    for value in getattr(ctx.args, "index", None) or []:
        for name in str(value).split(","):
            if name.strip() and name.strip() not in names:
                names.append(name.strip())
    if getattr(ctx.args, "index", None) and not names:
        raise UsageError("--index: name an index, for example --index cloudtrail.")
    return names or None


def _times(ctx: Context, everything: bool = False) -> Any:
    start = resolve_time(ctx.args.start, ctx.now, "--start", allow_all=everything)
    end = resolve_time(ctx.args.end, ctx.now, "--end")
    first = epoch_of(ctx.args.start, ctx.now, "--start", allow_all=everything)
    last = epoch_of(ctx.args.end, ctx.now, "--end")
    if first is not None and last is not None and first > last:
        raise UsageError("--start is after --end.")
    return start, end


def _query_text(ctx: Context) -> str:
    text = ctx.args.text
    if text == "-":
        text = ctx.read_stdin()
    if not text.strip():
        raise UsageError("Write a query to run, for example: trailgrep query "
                         "'eventName=ConsoleLogin | stats count() by sourceIPAddress'.")
    return text


# -- index -------------------------------------------------------------------------------

INDEX_COLUMNS = [
    ("name", "name"), ("events", "events"),
    ("size", lambda row: output.human_bytes(row.get("size_bytes"))),
    ("profile", "profile"),
    ("retention", lambda row: "%sd" % row["retention_days"] if row.get("retention_days")
     else None),
    ("earliest", lambda row: output.short_time(row.get("earliest_at"))),
    ("latest", lambda row: output.short_time(row.get("latest_at"))),
]


def index_list(ctx: Context) -> None:
    items = list(ctx.client().indexes.iter())
    ctx.emit_list(items, INDEX_COLUMNS, "No index yet. Create one with: trailgrep index create "
                                        "<name>")


def index_create(ctx: Context) -> None:
    args = ctx.args
    if args.retention_days is not None and args.retention_days < 1:
        raise UsageError("--retention-days must be 1 or more.")
    made = ctx.client().indexes.create(args.name, profile=args.profile,
                                       retention_days=args.retention_days,
                                       description=args.description)
    ctx.emit(made, "Created the index %s (profile %s)." % (made.get("name", args.name),
                                                          made.get("profile", args.profile)))


def index_describe(ctx: Context) -> None:
    from .lifecycle import hold_text
    found = ctx.client().indexes.get(ctx.args.name)
    ctx.emit_record(found, [
        ("name", found.get("name")), ("profile", found.get("profile")),
        ("events", found.get("events")),
        ("size", output.human_bytes(found.get("size_bytes"))),
        ("earliest", output.short_time(found.get("earliest_at"))),
        ("latest", output.short_time(found.get("latest_at"))),
        ("retention", "%s days" % found["retention_days"] if found.get("retention_days")
         else "kept for ever"),
        ("legal hold", hold_text(found.get("legal_hold"))),
        ("source types", found.get("sources")),
        ("description", found.get("description")),
        ("built in", found.get("builtin")),
        ("created", output.short_time(found.get("created_at"))),
    ])


def index_delete(ctx: Context) -> None:
    name = ctx.args.name
    if not ctx.args.yes:
        if not interactive(ctx.stdin):
            raise UsageError("Deleting the index %s removes every event in it and cannot be "
                             "undone. Pass --yes to delete it." % name)
        if not ctx.confirm("Delete the index %s and every event in it? This cannot be "
                           "undone. Type the index name to confirm:" % name, name):
            raise CliError("Nothing was deleted: the name did not match.")
    gone = ctx.client().indexes.delete(name)
    ctx.emit(gone, "Deleted the index %s." % name)


# -- query -------------------------------------------------------------------------------


def _rows_and_columns(result: Dict[str, Any]) -> Any:
    """`(rows as dicts, column names)` of a result object."""
    columns = result.get("columns")
    if result.get("rows") is not None and columns is not None:
        return [dict(zip(columns, row)) for row in result["rows"]], list(columns)
    events = [output.flatten(event) for event in result.get("events") or []]
    return events, output.event_columns(result.get("events") or [])


def _summary(result: Dict[str, Any], count: int, table: bool) -> str:
    meta = result.get("meta") or {}
    parts = ["%d %s" % (count, ("row" if table else "event") + ("" if count == 1 else "s"))]
    if isinstance(meta.get("matched"), int):
        parts.append("%d matched" % meta["matched"])
    elif isinstance(meta.get("at_least"), int) and not isinstance(meta["at_least"], bool):
        # A `head` had its rows and the search stopped there: nobody counted.
        parts.append("at least %d matched" % meta["at_least"])
    if isinstance(meta.get("scanned"), int):
        parts.append("%d scanned" % meta["scanned"])
    if isinstance(meta.get("total_ms"), (int, float)):
        parts.append("%d ms" % meta["total_ms"])
    if meta.get("partial"):
        parts.append("partial")
    if meta.get("more"):
        parts.append("more not shown")
    if meta.get("indexes"):
        parts.append("searched %s" % ", ".join(str(name) for name in meta["indexes"][:5])
                     + (" and %d more" % (len(meta["indexes"]) - 5)
                        if len(meta["indexes"]) > 5 else ""))
    return ", ".join(parts)


def run_query(ctx: Context) -> None:
    args = ctx.args
    kind = args.format or ("json" if ctx.json else "table")
    if args.limit < 0:
        raise UsageError("--limit must be 0 or more.")
    start, end = _times(ctx, everything=True)
    result = ctx.client().query.run(_query_text(ctx), start, end, limit=args.limit,
                                    max_scan=args.max_scan, index=_indexes(ctx))
    if kind == "json":
        ctx.write(output.to_json(result))
        return
    rows, names = _rows_and_columns(result)
    columns = [(name, name) for name in names]
    if kind == "csv":
        ctx.stdout.write(output.to_csv(rows, columns))
    else:
        if rows:
            ctx.write(output.table(rows, columns))
        ctx.write(_summary(result, len(rows), result.get("rows") is not None))
    for note in (result.get("meta") or {}).get("notes") or []:
        ctx.note(note)


# -- fields ------------------------------------------------------------------------------


def _top(field: Dict[str, Any], count: int) -> Optional[str]:
    values = field.get("top") or []
    shown = ["%s (%s)" % (output.cell(item.get("value"), 30), item.get("count"))
             for item in values[:count]]
    return ", ".join(shown) or None


def run_fields(ctx: Context) -> None:
    args = ctx.args
    if args.top < 0:
        raise UsageError("--top must be 0 or more.")
    start, end = _times(ctx)
    found = ctx.client().indexes.fields(args.index, start=start, end=end, sample=args.sample,
                                        top=args.top)
    if ctx.json:
        ctx.write(output.to_json(found))
        return
    fields = found.get("fields") or []
    ctx.write(output.table(fields, [
        ("field", "name"), ("type", "type"),
        ("coverage", lambda row: output.percent(row.get("coverage"))),
        ("distinct", "distinct"), ("top values", lambda row: _top(row, args.top)),
    ], limit=100, empty="No event in the index %s in this time range. Widen it with "
                        "--start, for example --start -7d." % args.index))
    if fields:
        ctx.write("%d fields from a sample of %s events." % (len(fields), found.get("sample")))


# -- export ------------------------------------------------------------------------------


def _count_rows(data: bytes, kind: str) -> int:
    """How many rows a file holds: CSV records after the heading, or JSON lines."""
    if kind != "csv":
        return sum(1 for line in data.splitlines() if line.strip())
    text = io.StringIO(data.decode("utf-8", "replace"), newline="")
    return max(0, sum(1 for _ in csv.reader(text)) - 1)


def run_export(ctx: Context) -> None:
    args = ctx.args
    kind = args.format
    if kind is None:
        kind = "jsonl" if args.out.lower().endswith((".jsonl", ".ndjson")) else "csv"
    if args.limit is not None and args.limit < 1:
        raise UsageError("--limit must be 1 or more.")
    fields = [name.strip() for name in (args.fields or "").split(",") if name.strip()] or None
    start, end = _times(ctx, everything=True)
    target = None  # type: Optional[str]
    if args.out != "-":
        target = os.path.abspath(os.path.expanduser(args.out))
        folder = os.path.dirname(target)
        if not os.path.isdir(folder):
            raise UsageError("--out: the folder %s does not exist." % folder)
    # `allow_partial`: the file is written whatever it holds, and the note below says
    # when its rows are made from part of the events.
    data = ctx.client().query.export(_query_text(ctx), start, end, format=kind, fields=fields,
                                     limit=args.limit, index=_indexes(ctx), allow_partial=True)
    if not isinstance(data, (bytes, bytearray)):
        raise CliError("The server did not send a file.")
    # What the server said about the file before its first byte: is it cut, and what
    # to do about it (the headers X-Trailgrep-More and X-Trailgrep-Note).
    more, remark = getattr(data, "more", False), getattr(data, "note", None)
    if target is None:
        ctx.stdout.write(bytes(data).decode("utf-8", "replace"))
        _export_note(ctx, more, remark)
        return
    scratch = target + ".part"
    try:
        with open(scratch, "wb") as handle:
            handle.write(data)
        os.replace(scratch, target)
    except OSError as err:
        try:
            os.remove(scratch)
        except OSError:
            pass
        raise CliError("%s could not be written: %s" % (target, err.strerror or err))
    rows = _count_rows(bytes(data), kind)
    ctx.emit({"path": target, "format": kind, "bytes": len(data), "rows": rows,
              "more": more, "note": remark},
             "Wrote %d rows (%s) to %s." % (rows, output.human_bytes(len(data)), target))
    _export_note(ctx, more, remark)


def _export_note(ctx: Context, more: Any, remark: Optional[str]) -> None:
    """Say on standard error that a file is cut, or may be: the server's own note when
    it sent one."""
    if remark:
        ctx.note(remark)
    elif more:
        ctx.note("The file is cut: there are more rows than it holds. Narrow the time "
                 "range or add a filter.")
