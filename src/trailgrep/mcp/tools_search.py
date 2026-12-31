"""Search tools: run a query, page its rows, count by a field, explain a query, read one
event and the events around it, translate a query from another language.

A query result is never returned whole. `run_query` answers with a summary (how many
rows, which columns, the top values of each, the first rows) and a `result_id`; the rows
are read in pages with `fetch_results`.
"""

import dataclasses
import re
from typing import Any, Dict, List, Optional

from trailgrep.core.flatten import iter_leaves
from trailgrep.core.timeutil import TimeError, parse_duration, parse_rfc3339
from trailgrep.query.stages import newest_first_key, oldest_first_key

from .common import (END, INDEX, START, bounded, field_ref, index_term, looks_wrong, quote,
                     records)
from .registry import ToolError, tool
from .render import clip, event_line, fit, summarize_columns
from .results import MAX_ROWS_PER_RESULT
from .tools_partial import (SCAN_STOPPED, counted, env_int, events_left_out, is_partial, oldest,
                            scan_note)

#: Rows of one query kept for paging.
STORE_ROWS = 1000
#: The environment variable for `FILTER_ROW_CHARS`.
FILTER_ROW_CHARS_VARIABLE = "TRAILGREP_MCP_FILTER_ROW_CHARS"


def _filter_row_chars() -> int:
    """`TRAILGREP_MCP_FILTER_ROW_CHARS`, read once when the program starts: from 1,000 to
    100,000,000 characters; 1,000,000 when it is not set or is no number."""
    return env_int(FILTER_ROW_CHARS_VARIABLE, 1000000, 1000, 100000000)


#: Characters of one row's text that `filter_regex` of `fetch_results` searches. A row
#: with more text is searched that far, and the page says how many rows that was.
FILTER_ROW_CHARS = _filter_row_chars()
_EVENT_SUMMARY = ("_type", "ecs.event.action", "ecs.event.outcome", "ecs.user.name",
                  "ecs.source.ip")
_NESTED_QUANTIFIER = re.compile(r"\([^()]*[+*][^()]*\)\s*[+*{]")


def _first_leaf(event: Dict[str, Any], path: str) -> Any:
    value = event  # type: Any
    for part in path.split("."):
        if isinstance(value, list):
            value = value[0] if value else None
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    if isinstance(value, list):
        value = value[0] if value else None
    return value if not isinstance(value, dict) else None


def _event_rows(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The lead fields of each event as a flat row, for the column summary."""
    return [{name: (event.get(name) if name.startswith("_") else _first_leaf(event, name))
             for name in _EVENT_SUMMARY} for event in events]


def _event_span(events: List[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    """The `_time` of the first and of the last of these events, as each is written;
    None when none of them names an instant. First and last are by the instant
    (`oldest_first_key`), not by the text: a whole second reads later than its own
    fractions, and a value that is no time at all reads later than a year."""
    timed = [event for event in events if newest_first_key(event)[0]]
    if not timed:
        return None
    # Of several events of one millisecond: the one that came first, both times.
    first = min(timed, key=oldest_first_key)
    last = max(timed, key=newest_first_key)
    return {"first": str(first.get("_time")), "last": str(last.get("_time"))}


def _table_rows(rows: List[Dict[str, Any]], columns: List[str]) -> List[List[Any]]:
    out = []
    for row in rows:
        cells = []
        for name in columns:
            value = row.get(name)
            if isinstance(value, str) and len(value) > 200:
                value = clip(value, 200)
            elif isinstance(value, list) and len(value) > 20:
                value = value[:20] + ["+%d more" % (len(value) - 20)]
            cells.append(value)
        out.append(cells)
    return out


def _meta_flags(meta: Dict[str, Any]) -> Dict[str, Any]:
    out = {"matched": meta.get("matched"), "scanned": meta.get("scanned")}  # type: Dict[str, Any]
    if not counted(meta):
        # The events read so far, not the events that match: never left to be taken for
        # the total (`trailgrep.query.Result`).
        out["matched_exact"] = False
        if out["matched"] is None:
            # A `head` stopped the read: the server gives the number as `at_least`.
            # Here a lower bound is `matched` with `matched_exact: false`, always.
            out["matched"] = meta.get("at_least")
    if meta.get("partial"):
        out["partial"] = SCAN_STOPPED
    if meta.get("approximate"):
        out["approximate"] = "Distinct counts or percentiles are estimates."
    notes = [str(note) for note in (meta.get("notes") or [])]
    if notes:
        out["notes"] = notes[:3]
    if len(notes) > 3:
        out["notes_not_shown"] = len(notes) - 3
    return out


def _left_out(is_table: bool, meta: Dict[str, Any], kept: int) -> Dict[str, Any]:
    """What a result that holds fewer rows than its query produced says about itself;
    nothing when it holds them all.

    A table is cut when the query returned more rows than one result keeps
    (`MAX_ROWS_PER_RESULT`). An event result is cut when the server says that matching
    events remain beyond the ones it returned (`meta["more"]`): one read keeps
    `STORE_ROWS` of them, and the server may return fewer to this caller. How many are
    left out is said only when the server counted them (`events_left_out`). Both numbers
    are constants, not settings.
    """
    if not is_table:
        return events_left_out(meta, kept, STORE_ROWS)
    whole = meta.get("rows_returned")
    if isinstance(whole, bool) or not isinstance(whole, int) or whole <= kept:
        return {}
    note = ("The query returned %d rows; this result keeps the first %d and leaves the "
            "other %d out, where fetch_results cannot read them. To see them, make "
            "the table smaller in the query: sort it and keep the top rows (`| sort "
            "-count | head 100`), group by fewer fields, add filter terms, or narrow "
            "the range." % (whole, kept, whole - kept))
    return {"complete": False, "rows_left_out": whole - kept, "note": note}


@tool(
    "run_query",
    title="Run a query",
    description="""Runs a query over a time range and returns a summary, not the full
    result: the number of rows, the columns, the most common values of each column and
    the first rows, plus a `result_id`. Read more rows with fetch_results(result_id).
    A result keeps at most 1,000 events or 5,000 table rows: when the query produced
    more, the result says `complete: false`, how many rows it leaves out
    (`rows_left_out`, when the server counted them) and, in `note`, how to get them.
    `matched` is the number of events that match unless the result says
    `matched_exact: false`: then it is a lower bound. `partial` means that the scan
    limit stopped the query, so its rows are made from part of the events.
    The time range is passed as start and end (default: the last 24 hours), never inside
    the query text. A query without stages returns events, newest first, one per line; a
    query with stats, top, timechart or similar returns a table. If the query does not
    parse, the error gives the character position and a hint. Prefer aggregating in the
    query (stats, top) to reading many raw events.""",
    permission="query:run",
    input_schema={
        "properties": {
            "query": {"type": "string", "minLength": 1,
                      "description": "Query text: a filter and optional stages, for "
                                     "example `ecs.user.name=alice | stats count() by "
                                     "ecs.event.action`."},
            "start": START, "end": END,
            "max_rows": {"type": "integer", "minimum": 1, "maximum": 200,
                         "description": "Rows shown in this result. Default 20. The other "
                                        "rows the result keeps stay readable through "
                                        "fetch_results."},
        },
        "required": ["query"],
    },
    examples=[
        {"query": "eventName=ConsoleLogin ecs.event.outcome=failure | stats count() as n "
                  "by ecs.source.ip | sort -n | head 20", "start": "-24h"},
        {"query": "ecs.user.name=alice", "start": "2026-12-24T00:00:00Z",
         "end": "2026-12-24T12:00:00Z", "max_rows": 50},
    ],
)
def run_query(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    text = args["query"]
    start, end = ctx.times(args)
    shown = bounded(args.get("max_rows"), 20, 1, 200)
    result = ctx.query(text, start, end, limit=STORE_ROWS)
    rows = records(result)
    is_table = bool(getattr(result, "is_table", False))
    meta = result.meta or {}
    columns = list(result.columns or []) if is_table else []
    # The kept result carries how many rows the query returned and whether it has stages
    # (the server's count is then of the events before them), so that every page of it
    # can say whether rows were left out.
    stored = dict(meta, rows_returned=len(rows), staged=bool(ctx.parse(text).stages))
    result_id = ctx.keep(rows, columns, stored, text, start, end, is_table)
    kept = min(len(rows), MAX_ROWS_PER_RESULT)
    out = {
        "result_id": result_id,
        "kind": "table" if is_table else "events",
        "range": {"start": ctx.stamp(start), "end": ctx.stamp(end)},
        "rows_total": kept,
    }  # type: Dict[str, Any]
    out.update(_meta_flags(meta))
    warnings = looks_wrong(text)
    if is_table:
        out.update(_left_out(True, stored, kept))
        out["columns"] = columns
        if len(rows) > shown:
            out["column_summary"] = summarize_columns(rows, columns)
        out["rows"] = _table_rows(rows[:shown], columns)
        key = "rows"
    else:
        cut = _left_out(False, stored, kept)
        out.update(cut)
        out["column_summary"] = summarize_columns(_event_rows(rows), _EVENT_SUMMARY)
        found = _event_span(rows)
        if found:
            out["event_span"] = found
        if cut and rows:
            # The summaries below are read from the events kept, not from all that match.
            out["summary_covers"] = ("column_summary and event_span are of the %d events "
                                     "kept, not of every event that matches." % kept)
        out["events"] = [event_line(event) for event in rows[:shown]]
        key = "events"
    if not rows:
        out.pop("column_summary", None)
        warnings.append("No rows. Check the field names with top_fields, try : instead of "
                        "= for a partial match, or widen start.")
    if warnings:
        out["warnings"] = warnings
    more = ("Call fetch_results(result_id=\"%s\", offset=%d) for the next rows."
            % (result_id, shown))
    fitted = fit(out, ctx.limit - 120, lists=[key, "column_summary"], more=more)
    listed = fitted.get(key)
    count = len(listed) if isinstance(listed, list) else 0
    if count < kept:
        fitted["next"] = ("fetch_results(result_id=\"%s\", offset=%d)" % (result_id, count))
        if "truncated" in fitted:
            fitted["truncated"]["more"] = "Call %s for the next rows." % fitted["next"]
    return fitted


def _row_text(row: Dict[str, Any], is_table: bool) -> str:
    """Every field of a row as `name=value` text, which is what `filter_regex` searches."""
    if is_table:
        return " ".join("%s=%s" % (name, value) for name, value in row.items())
    return " ".join("%s=%s" % (path, leaf) for path, leaf in iter_leaves(row))


def _project(row: Dict[str, Any], fields: List[str], is_table: bool) -> Dict[str, Any]:
    if is_table:
        return {name: row.get(name) for name in fields}
    leaves = {}  # type: Dict[str, List[Any]]
    for path, leaf in iter_leaves(row):
        if path in fields:
            leaves.setdefault(path, []).append(leaf)
    out = {}  # type: Dict[str, Any]
    for name in fields:
        found = leaves.get(name)
        if name in ("_time", "_type", "_id", "_index") and name in row:
            out[name] = row[name]
        elif found:
            out[name] = found[0] if len(found) == 1 else found[:20]
            if len(found) > 20:
                out[name].append("+%d more" % (len(found) - 20))
        else:
            out[name] = None
    return out


@tool(
    "fetch_results",
    title="Read rows of a query result",
    description="""Reads rows of a result that run_query (or entity_timeline) returned,
    by its result_id. Page with offset and limit. Pass `fields` to get only those columns
    or event fields as objects; without it events come one per line and table rows as
    lists in column order. `filter_regex` keeps only rows whose text matches a regular
    expression (case-insensitive), which is a cheap way to search inside a result without
    running the query again. It searches the rows the result keeps: a page of a result
    that is cut says `complete: false`, and `filter_partial` says when rows were too
    long to be searched to their end. A result_id stays valid for 30 minutes and only
    for the caller who made it.""",
    permission="query:run",
    input_schema={
        "properties": {
            "result_id": {"type": "string", "pattern": "^res_[0-9a-f]{16}$",
                          "description": "The result_id from run_query, for example "
                                         "res_0123456789abcdef."},
            "fields": {"type": "array", "items": {"type": "string", "minLength": 1},
                       "maxItems": 30,
                       "description": "Columns or event field paths to return."},
            "offset": {"type": "integer", "minimum": 0,
                       "description": "Rows to skip. Default 0."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 500,
                      "description": "Rows to return. Default 50."},
            "filter_regex": {"type": "string", "maxLength": 200,
                             "description": "Keep rows whose text matches this regular "
                                            "expression."},
        },
        "required": ["result_id"],
    },
    examples=[
        {"result_id": "res_0123456789abcdef", "offset": 20, "limit": 50},
        {"result_id": "res_0123456789abcdef", "fields": ["_time", "eventName",
                                                         "ecs.source.ip"],
         "filter_regex": "AccessDenied"},
    ],
)
def fetch_results(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    result_id = args["result_id"]
    entry = ctx.kept(result_id)
    if entry is None:
        raise ToolError("There is no result %s for you; it expired or never existed."
                        % result_id, code="unknown_result",
                        hint="Results are kept for 30 minutes. Call run_query again and "
                             "use the new result_id.")
    offset = bounded(args.get("offset"), 0, 0, 10 ** 9)
    limit = bounded(args.get("limit"), 50, 1, 500)
    fields = [str(name) for name in (args.get("fields") or [])]
    rows = entry.records
    pattern = args.get("filter_regex")
    unsearched = 0
    if pattern:
        if _NESTED_QUANTIFIER.search(pattern):
            raise ToolError("`filter_regex` nests one repetition inside another, which can "
                            "take very long to match.", code="invalid_regex",
                            hint="Simplify the expression, for example (a+)+ to a+.")
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error as err:
            raise ToolError("`filter_regex` is not a regular expression: %s." % (err,),
                            code="invalid_regex",
                            hint="Escape special characters with a backslash, or use a "
                                 "plain word.")
        matching = []
        for row in rows:
            ctx.check_cancelled()  # a row can be long: a cancelled call stops between rows
            text = _row_text(row, entry.is_table)
            if compiled.search(text[:FILTER_ROW_CHARS]):
                matching.append(row)
            elif len(text) > FILTER_ROW_CHARS:
                unsearched += 1  # no match as far as it was searched; the rest is unknown
        rows = matching
        ctx.check_cancelled()
    page = rows[offset:offset + limit]
    out = {"result_id": result_id, "kind": "table" if entry.is_table else "events",
           "offset": offset, "rows_total": len(rows)}  # type: Dict[str, Any]
    if pattern:
        out["filtered_from"] = len(entry.records)
    if unsearched:
        out["rows_searched_in_part"] = unsearched
        out["filter_partial"] = (
            "%d rows have more than %d characters of text and no match in the first %d, "
            "which is as far as filter_regex searches one row: a match further in is not "
            "found. Search for it with run_query, which reads whole events."
            % (unsearched, FILTER_ROW_CHARS, FILTER_ROW_CHARS))
    # A page of a result that was cut says so, the last page included: without it the end
    # of the kept rows reads as the end of the result. So does a page of a result that
    # the scan limit stopped.
    if is_partial(entry.meta):
        out["partial"] = SCAN_STOPPED
    out.update(_left_out(entry.is_table, entry.meta or {}, len(entry.records)))
    if fields:
        out["rows"] = [_project(row, fields, entry.is_table) for row in page]
        key = "rows"
    elif entry.is_table:
        out["columns"] = entry.columns
        out["rows"] = _table_rows(page, entry.columns)
        key = "rows"
    else:
        out["events"] = [event_line(event) for event in page]
        key = "events"
    fitted = fit(out, ctx.limit - 160, lists=[key],
                 more="Call fetch_results again with a larger offset.")
    listed = fitted.get(key)
    count = len(listed) if isinstance(listed, list) else 0
    fitted["returned"] = count
    if offset + count < len(rows):
        fitted["next_offset"] = offset + count
        if "truncated" in fitted:
            fitted["truncated"]["more"] = (
                "Call fetch_results(result_id=\"%s\", offset=%d) for the next rows; pass "
                "fields to make each row smaller." % (result_id, offset + count))
    return fitted


@tool(
    "count_by",
    title="Count events by a field",
    description="""Counts the events that match a filter, grouped by one field, most
    common value first. This is the fastest way to answer "who", "from where" and "what
    kind": for example filter `eventName=ConsoleLogin ecs.event.outcome=failure` with
    field `ecs.source.ip`. Also returns the total number of matching events, how many of
    them have the field, and the number of distinct values. When the scan limit stopped
    a count, `partial` says so and `lower_bounds` names the numbers that are lower
    bounds. The filter is filter text only (no | stages); leave it empty to count every
    event.""",
    permission="query:run",
    input_schema={
        "properties": {
            "filter": {"type": "string",
                       "description": "Filter text without stages, for example "
                                      "`_index=cloudtrail errorCode:*`. Empty means all "
                                      "events."},
            "field": {"type": "string", "minLength": 1,
                      "description": "Field to group by, for example ecs.source.ip."},
            "start": START, "end": END,
            "top": {"type": "integer", "minimum": 1, "maximum": 200,
                    "description": "Values to return. Default 20."},
        },
        "required": ["field"],
    },
    examples=[
        {"filter": "eventName=ConsoleLogin ecs.event.outcome=failure",
         "field": "ecs.source.ip", "start": "-24h", "top": 10},
        {"field": "_type"},
    ],
)
def count_by(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    field = field_ref(args["field"])
    top = bounded(args.get("top"), 20, 1, 200)
    start, end = ctx.times(args)
    text = (args.get("filter") or "").strip() or "*"
    parsed = ctx.parse(text)
    if parsed.stages:
        raise ToolError("`filter` must not contain | stages.", code="invalid_query",
                        hint="Pass only the filter here. For a pipeline use run_query.")
    totals = ctx.query("%s | stats count() as events, count(%s) as with_field, dc(%s) as "
                       "distinct_values" % (text, field, field), start, end, limit=1)
    groups = ctx.query("%s | stats count() as count by %s | sort -count | head %d"
                       % (text, field, top), start, end, limit=top)
    total_rows = records(totals)
    summary = dict(total_rows[0]) if total_rows else {}
    # Each number is the engine's own, or is named as a lower bound: the totals and the
    # groups are two queries, and either can be stopped by the scan limit on its own.
    lower = []  # type: List[str]
    said = scan_note(totals) or scan_note(groups)
    if is_partial(totals):
        # The three totals were counted over the events read. The engine counts the
        # matching events without reading them, so that number is asked for alone.
        alone = ctx.query("%s | stats count() as events" % text, start, end, limit=1)
        counted_rows = records(alone)
        if counted_rows and not is_partial(alone):
            summary["events"] = counted_rows[0].get("events", 0)
        else:
            lower.append("events")
        lower.extend(("events_with_field", "distinct_values"))
    if is_partial(groups):
        lower.append("values")
    values = [[row.get(args["field"], row.get(field)), row.get("count")]
              for row in records(groups)]
    out = {
        "field": args["field"],
        "range": {"start": ctx.stamp(start), "end": ctx.stamp(end)},
        "events": summary.get("events", 0),
        "events_with_field": summary.get("with_field", 0),
        "distinct_values": summary.get("distinct_values", 0),
        "values": values,
    }  # type: Dict[str, Any]
    if lower:
        out["partial"] = ("The scan limit stopped a count early: %s %s made from the newest "
                          "events read only, so %s. Narrow the time range or add filter "
                          "terms.%s"
                          % (", ".join("`%s`" % name for name in lower),
                             "is" if len(lower) == 1 else "are",
                             "it is a lower bound" if len(lower) == 1
                             else "they are lower bounds",
                             " The server says: %s" % said if said else ""))
        out["lower_bounds"] = lower
    if (groups.meta or {}).get("approximate") or (totals.meta or {}).get("approximate"):
        out["approximate"] = "Distinct counts or percentiles are estimates."
    warnings = looks_wrong(text)
    if not values and out["events"]:
        warnings.append("Events match the filter but none has the field %s. top_fields "
                        "shows the fields that exist." % args["field"])
    if warnings:
        out["warnings"] = warnings
    return out


count_by.lists = ("values",)  # type: ignore[attr-defined]
count_by.more = "Pass a smaller `top`, or add filter terms."  # type: ignore[attr-defined]


def _stage_name(stage: Any) -> str:
    return type(stage).__name__.lower()


#: The most index names `explain_query` lists.
_MOST_INDEXES = 50


_PLANS = {
    "engine": "The search engine aggregates the first stage. No event is read.",
    "rows": "The server reads the matching events and runs the stages in memory.",
    "events": "The matching events are returned as they are.",
}
_SUPERSET = ("The engine returns a superset and the server checks each event, so a broad "
             "time range is slow.")
_ASK = "Leave `estimate` on to find out."


def _parsed_plan(parsed: Any) -> Dict[str, Any]:
    """What the text alone says about how a query runs. Nothing is asked of the engine,
    so only what holds for any data is claimed: a filter the engine can always evaluate
    exactly, and a first stage the engine has no aggregation for. The rest depends on
    what the fields hold in the range, which only the executor finds out."""
    from trailgrep.query import compile_engine_filter, plan_pushdown
    plan = {}  # type: Dict[str, Any]
    try:
        compiled = compile_engine_filter(parsed.filter)
    except Exception as err:  # noqa: BLE001 - subqueries are resolved only when it runs
        plan["filter_exact_in_engine"] = None
        plan["notes"] = ["The filter uses let bindings or subqueries, which are resolved "
                         "when the query runs (%s)." % clip(str(err), 120)]
    else:
        plan["filter_exact_in_engine"] = True if compiled.exact else None
        if not compiled.exact:
            notes = [clip(str(note), 200) for note in (compiled.notes or [])][:4]
            plan["notes"] = notes + ["Whether the server has to check events after the "
                                     "engine depends on the data in the range. " + _ASK]
    if parsed.stages:
        try:
            possible = plan_pushdown(parsed.stages[0]) is not None
        except Exception:  # noqa: BLE001 - a stage the planner does not know
            possible = False
        if possible:
            plan["first_stage_in_engine"] = None
            plan["first_stage_note"] = ("The engine can aggregate this stage, but whether "
                                        "it does depends on the data in the range. " + _ASK)
        else:
            plan["first_stage_in_engine"] = False
    return plan


def _executor_plan(found: Dict[str, Any], stages: bool) -> Dict[str, Any]:
    """The plan of `ctx.explain`, which is the executor's own account, as plan entries.

    Nothing is decided here. `plan_pushdown` and `compile_engine_filter` only say what
    could be done; the executor decides after it has asked the engine what the fields
    hold in the indexes and the range (text among numbers, values of 255 bytes or more,
    lists under `count(f)`), and under the caller's data scope."""
    kind = found["plan"]
    plan = {"executor_plan": kind, "executor_plan_means": _PLANS[kind],
            "filter_exact_in_engine": bool(found["exact"])}  # type: Dict[str, Any]
    notes = [clip(str(note), 200) for note in found["notes"]]
    if stages:
        plan["first_stage_in_engine"] = bool(found["pushdown"])
        why = [note for note in notes if "in memory" in note]
        if why and not found["pushdown"]:
            plan["first_stage_note"] = why[0]
            notes.remove(why[0])
        elif found.get("scoped"):
            plan["first_stage_note"] = ("The data scope of your role makes the server read "
                                        "the matching events and run the stages itself.")
    if notes:
        plan["notes"] = notes[:4]
    if not found["exact"]:
        plan["meaning"] = _SUPERSET
    return plan


@tool(
    "explain_query",
    title="Explain a query before running it",
    description="""Parses a query without returning its rows and reports: whether it
    parses (with the position of an error), the canonical form as the server read it,
    which indexes it searches, how the server would run it (`plan`), what the result
    will be (events or a table), an estimate of how many events the filter matches in
    the time range, and warnings about likely mistakes. `plan` is the answer of the code
    that runs queries, for your role and the data in the range: `executor_plan` is
    `engine` (the search engine aggregates the first stage, which is fast at any size),
    `rows` (the server reads the matching events and aggregates them, which is bounded
    by the scan limit) or `events`. Use it before an expensive query, and whenever a
    query returns something surprising: the canonical form shows how the query was
    actually understood.""",
    permission="query:run",
    input_schema={
        "properties": {
            "query": {"type": "string", "minLength": 1, "description": "Query text."},
            "start": START, "end": END,
            "estimate": {"type": "boolean",
                         "description": "Count the events the filter matches and ask "
                                        "the server how it would run the query. Default "
                                        "true; pass false to parse only: then the plan "
                                        "holds only what the text alone decides."},
        },
        "required": ["query"],
    },
    examples=[
        {"query": "eventName=ConsoleLogin errorCode:* or errorMessage:*", "start": "-7d"},
        {"query": "_index=cloudtrail | stats count() by eventName", "estimate": False},
    ],
)
def explain_query(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    from trailgrep.query import ast, format_query
    text = args["query"]
    parsed = ctx.parse(text)
    start, end = ctx.times(args)
    out = {"parses": True, "canonical": format_query(parsed),
           "range": {"start": ctx.stamp(start), "end": ctx.stamp(end)}}  # type: Dict[str, Any]
    out["indexes"] = list(parsed.indexes) if parsed.indexes else "every index you may read"
    stages = list(parsed.stages or ())
    transforming = [stage for stage in stages
                    if _stage_name(stage) not in ("head", "tail", "sort", "where", "dedup",
                                                  "fields", "limit")]
    out["returns"] = "a table" if transforming else "events, newest first"
    out["stages"] = [_stage_name(stage) for stage in stages]
    plan = _parsed_plan(parsed)
    if args.get("estimate", True):
        try:
            found = ctx.explain(text, start, end)
        except ToolError as err:
            plan.setdefault("notes", []).append("The server could not plan the query: %s"
                                                % clip(err.message, 200))
        else:
            plan = _executor_plan(found, bool(stages))
            if found["indexes"]:
                out["indexes"] = found["indexes"][:_MOST_INDEXES]
                if len(found["indexes"]) > _MOST_INDEXES:
                    out["indexes_not_listed"] = len(found["indexes"]) - _MOST_INDEXES
    if parsed.lets:
        plan["subqueries"] = len(parsed.lets)
    out["plan"] = plan
    warnings = looks_wrong(text)
    if isinstance(parsed.filter, ast.MatchAll) and not parsed.indexes:
        warnings.append("The filter matches every event in every index. Add _index= or "
                        "filter terms.")
    if isinstance(parsed.filter, ast.Or) and any(isinstance(child, ast.And)
                                                  for child in parsed.filter.children):
        warnings.append("`or` is at the top level, so the filter is a list of "
                        "alternatives: (a b) or c. If you meant a and (b or c), put "
                        "parentheses around the or.")
    if not stages:
        warnings.append("No stage: the result is raw events. Add stats, top or head to "
                        "keep it small.")
    if args.get("estimate", True):
        try:
            bare = dataclasses.replace(parsed, stages=())
            counted = ctx.query(format_query(bare) + " | count", start, end, limit=1)
            rows = records(counted)
            matched = rows[0].get("count") if rows else 0
            cost = {"matching_events": matched}  # type: Dict[str, Any]
            if (counted.meta or {}).get("partial"):
                cost["partial"] = "The count stopped at the scan limit; the real number is higher."
            if isinstance(matched, int):
                if matched == 0:
                    warnings.append("The filter matches no event in this range.")
                elif matched > 100000 and not transforming:
                    warnings.append("%d events match. Aggregate with stats or narrow the "
                                    "range before reading events." % matched)
            out["cost"] = cost
        except ToolError as err:
            out["cost"] = {"error": err.message}
    if warnings:
        out["warnings"] = warnings
    return out


def _find_event(ctx: Any, event_id: str, index: Any, start: Optional[int],
                end: Optional[int]) -> Optional[Dict[str, Any]]:
    result = ctx.query("%s_id=%s" % (index_term(index), quote(event_id)), start, end, limit=1)
    events = records(result)
    return events[0] if events else None


_EVENT_ID = {"type": "string", "minLength": 1, "maxLength": 128,
             "description": "The event's _id, as shown in event lines (id=...)."}


@tool(
    "get_event",
    title="Read one event in full",
    description="""Returns one event with every field, by its `_id` (shown as id=... in
    event lines). Event lines are shortened; call this when you need the complete event,
    for example the full request parameters. Pass the index when you know it; pass start
    and end to search a bounded range (the default is all time). Long values are cut and
    marked.""",
    permission="query:run",
    input_schema={
        "properties": {"id": _EVENT_ID, "index": INDEX, "start": START, "end": END},
        "required": ["id"],
    },
    examples=[{"id": "0f3a9c2b7d6e5f41"},
              {"id": "0f3a9c2b7d6e5f41", "index": "cloudtrail", "start": "-7d"}],
)
def get_event(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    start, end = ctx.times(args, default_start=None, default_end=None)
    event = _find_event(ctx, args["id"], args.get("index"), start, end)
    if event is None:
        raise ToolError("No event with id %s was found." % args["id"], code="not_found",
                        hint="Check the id, pass the index it is in, or widen start. An "
                             "event in an index your role cannot read is not found either.")
    return {"event": event}


def _span(value: Any, name: str, default: int) -> int:
    if value is None or value == "":
        return default
    try:
        seconds = float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) \
            else parse_duration(str(value))
    except (TimeError, ValueError):
        raise ToolError("`%s` is not a duration." % name, code="invalid_duration",
                        hint="Use forms like 30s, 5m, 1h.")
    if seconds < 0 or seconds > 7 * 86400:
        raise ToolError("`%s` must be between 0 and 7d." % name, code="invalid_duration",
                        hint="Use forms like 30s, 5m, 1h.")
    return int(seconds)


@tool(
    "surrounding_events",
    title="Events around one event",
    description="""Returns the events just before and just after one event, oldest
    first, with the anchor event marked `>>`. Use it to see what led to an event and
    what followed. By default it shows every event in the same index within 5 minutes
    on each side. Pass `same_field` to keep only events that share the anchor's value of
    a field, for example ecs.user.name or ecs.source.ip, which follows one actor. The
    events shown on a side are the ones next to the anchor: a side that could not be
    read in order up to the anchor is left out, and `partial` says why.""",
    permission="query:run",
    input_schema={
        "properties": {
            "id": _EVENT_ID, "index": INDEX,
            "before": {"type": "string", "description": "How far back to look, for "
                                                        "example 5m. Default 5m."},
            "after": {"type": "string", "description": "How far forward to look. "
                                                       "Default 5m."},
            "same_field": {"type": "string",
                           "description": "Keep only events with the anchor's value of "
                                          "this field, for example ecs.user.name."},
            "limit": {"type": "integer", "minimum": 2, "maximum": 200,
                      "description": "Most events to return, split between both sides. "
                                     "Default 40."},
        },
        "required": ["id"],
    },
    examples=[{"id": "0f3a9c2b7d6e5f41"},
              {"id": "0f3a9c2b7d6e5f41", "index": "cloudtrail", "before": "15m",
               "after": "1h", "same_field": "ecs.user.name", "limit": 60}],
)
def surrounding_events(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    anchor = _find_event(ctx, args["id"], args.get("index"), None, None)
    if anchor is None:
        raise ToolError("No event with id %s was found." % args["id"], code="not_found",
                        hint="Check the id and pass the index it is in.")
    try:
        moment = parse_rfc3339(str(anchor.get("_time"))).timestamp()
    except (TimeError, ValueError, TypeError):
        raise ToolError("The event has no usable _time.", code="invalid_event")
    before = _span(args.get("before"), "before", 300)
    after = _span(args.get("after"), "after", 300)
    limit = bounded(args.get("limit"), 40, 2, 200)
    half = max(limit // 2, 1)
    text = index_term(args.get("index") or anchor.get("_index")) or "* "
    pinned = None
    if args.get("same_field"):
        name = field_ref(args["same_field"], "same_field")
        value = None
        for path, leaf in iter_leaves(anchor):
            if path == args["same_field"]:
                value = leaf
                break
        if value is None:
            raise ToolError("The anchor event has no field %s." % args["same_field"],
                            code="invalid_field",
                            hint="get_event shows the fields the event has.")
        text += "%s=%s " % (name, quote(value))
        pinned = {"field": args["same_field"], "value": value}
    whole = int(moment)
    anchor_id = anchor.get("_id")

    def holds_anchor(events: List[Dict[str, Any]]) -> bool:
        return anchor_id is not None and any(event.get("_id") == anchor_id
                                             for event in events)

    # Each side is read from the far end of the anchor's second towards the anchor: the
    # newest events up to the end of that second, and the oldest from its start. A read
    # that holds the anchor, or every event of its window, is an unbroken run around the
    # anchor. One that holds neither is made of events on the far side of the anchor's
    # second (more share that second than were asked for), so it is read again, larger,
    # and when a read as large as one result keeps still has no anchor, its events are
    # not next to the anchor and are not shown as if they were.
    problems = []  # type: List[str]
    asked = half + 1
    while True:
        result = ctx.query(text.strip() or "*", whole - before, whole + 1, limit=asked)
        earlier = records(result)
        earlier_whole = not (result.meta or {}).get("more") and not is_partial(result)
        if earlier_whole or holds_anchor(earlier) or asked >= STORE_ROWS:
            break
        asked = min(STORE_ROWS, asked * 4)
    if not (earlier_whole or holds_anchor(earlier)):
        earlier = []
        problems.append("More than %d events share the anchor's second after it, so the "
                        "events before the anchor were not reached and none is shown."
                        % asked)
    asked = half + 1
    while True:
        later, problem, more = oldest(ctx, text.strip(), whole, whole + after + 1, asked)
        later_whole = len(later) < asked and not more and problem is None
        if later_whole or problem or holds_anchor(later) or asked >= STORE_ROWS:
            break
        asked = min(STORE_ROWS, asked * 4)
    if problem:
        later = []
        problems.append("The events after the anchor could not be read in order: %s"
                        % problem)
    elif not (later_whole or holds_anchor(later)):
        later = []
        problems.append("More than %d events share the anchor's second before it, so the "
                        "events after the anchor were not reached and none is shown."
                        % asked)
    seen = set()
    ordered = []  # type: List[Dict[str, Any]]
    for event in list(reversed(earlier)) + [anchor] + later:
        key = event.get("_id") or id(event)
        if key in seen:
            continue
        seen.add(key)
        ordered.append(event)
    # Oldest first by the instant, not by the text of `_time` (`oldest_first_key`): the
    # anchor of a whole second comes before what followed it within that second.
    ordered.sort(key=oldest_first_key)
    at = next((index for index, event in enumerate(ordered)
               if event is anchor or (anchor_id is not None
                                      and event.get("_id") == anchor_id)), 0)
    leading, following = ordered[:at], ordered[at + 1:]
    shown = leading[-half:] + [ordered[at]] + following[:half]
    lines = [(">> " if event is ordered[at] else "   ") + event_line(event)
             for event in shown]
    out = {"anchor": {"id": anchor_id, "time": anchor.get("_time")},
           "window": {"start": ctx.stamp(whole - before), "end": ctx.stamp(whole + after + 1)},
           "events": lines}  # type: Dict[str, Any]
    if pinned:
        out["same"] = pinned
    if len(leading) > half or len(following) > half or not earlier_whole or not later_whole:
        out["note"] = ("More events exist in the window than were returned. Raise limit, "
                       "shorten before/after, or pass same_field.")
    if problems:
        out["partial"] = " ".join(problems)
    return out


surrounding_events.lists = ("events",)  # type: ignore[attr-defined]
surrounding_events.more = ("Pass same_field or a smaller before/after "  # type: ignore[attr-defined]
                           "to see fewer events.")


@tool(
    "translate_query",
    title="Translate a query from another language",
    description="""Converts a query written in another product's language (Splunk SPL,
    a Sigma rule, or Scanner syntax) into this query language. Returns the converted
    query, notes on what changed, and what could not be converted. A time range found in
    the source query is returned separately because here it is passed as start and end.
    Always read the notes: a translation that leaves something out is marked incomplete.""",
    permission="query:run",
    input_schema={
        "properties": {
            "query": {"type": "string", "minLength": 1,
                      "description": "The query or rule text to convert."},
            "from": {"type": "string", "enum": ["auto", "spl", "sigma", "scanner"],
                     "description": "Source language. Default auto (detect)."},
        },
        "required": ["query"],
    },
    examples=[{"query": "index=aws sourcetype=aws:cloudtrail eventName=ConsoleLogin "
                        "| stats count by sourceIPAddress", "from": "spl"}],
)
def translate_query(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    source = args.get("from") or "auto"
    try:
        import trailgrep.translate as translator
    except Exception:  # noqa: BLE001
        translator = None
    function = None
    for name in ("translate", "translate_query"):
        function = getattr(translator, name, None) if translator is not None else None
        if callable(function):
            break
    if not callable(function):
        raise ToolError("Query translation is not installed on this server.",
                        code="not_available",
                        hint="Rewrite the query by hand; get_docs(section=\"syntax\") and "
                             "get_docs(section=\"mistakes\") cover the differences.")
    wanted = None if source == "auto" else source
    try:
        try:
            translated = function(args["query"], source=wanted)
        except TypeError:
            translated = function(args["query"], wanted)
    except ToolError:
        raise
    except Exception as err:  # noqa: BLE001 - the translator's own error types
        if type(err).__name__ in ("TranslateError", "Unsupported", "QueryError", "ValueError"):
            raise ToolError("The query could not be translated: %s" % (err,),
                            code="untranslatable", position=getattr(err, "position", None),
                            hint="Name the source language with `from`, or rewrite the "
                                 "unsupported part by hand.")
        raise
    out = translated.to_dict() if hasattr(translated, "to_dict") else dict(translated)
    query = out.get("query")
    if isinstance(query, str) and query:
        try:
            ctx.parse(query)
            out["parses"] = True
        except ToolError as err:
            out["parses"] = False
            out["parse_error"] = err.message
    return {key: value for key, value in out.items() if value not in (None, [], {})}
