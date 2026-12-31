"""Query endpoints: run, validate, suggest, histogram, export, context, live tail, query
jobs and the caller's query history.

Every read of events goes through `app.query`, which applies the caller's data scope.
An index the query names outright is also checked here, so the refusal is a clear 403.
The logic is in `trailgrep.queryapi`; see docs/spec/api.md, sections 2 and 7. Response
shapes follow the web app's fixtures in `web/mock/` and add to them.

What the six POST endpoints that take a query share:

- `query`: the query text. Empty (or left out) means every event in the time range,
  which the query language writes `*`.
- `index`: a name, a pattern, several separated by commas, or a list of them. It means
  what `_index=(a b)` at the front of the query means, and the caller's data scope
  applies to it in the same way. A query that names its indexes itself cannot also be
  sent with `index`. `indexes` is read as `index`.
- `start`, `end`: see `trailgrep.queryapi.timerange`. `start` may be `all`.
- A field the endpoint does not take is refused (400 `invalid_request`, with `field` and
  `accepted`), never ignored: an ignored field is an answer to another question.
- A result that is cut says so: `meta.more` is true and a note in `meta.notes` says what
  to do. The most events one query returns is the server's `query_max_limit`.
"""

import dataclasses
import json
import re
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple

from trailgrep.api import ApiError, Response, error_response
from trailgrep.queryapi import context as around_events
from trailgrep.queryapi import export as exporter
from trailgrep.queryapi import histogram as charts
from trailgrep.queryapi import service, settings
from trailgrep.queryapi import tail as live
from trailgrep.queryapi.indexes import searched_indexes, shared_caps
from trailgrep.queryapi.suggest import DEFAULT_LIMIT as SUGGEST_LIMIT
from trailgrep.lifecycle.guard import wrap as _guarded
from trailgrep.queryapi.timerange import duration_seconds, resolve_range

DEFAULT_LIMIT = 100
MAX_LIMIT = 10000        # when the app does not say: see `_max_limit`
MAX_QUERY_CHARS = 100000
MAX_INDEX_NAMES = 100
EVERYTHING = "*"         # what an empty query means
#: On an export whose rows are made from part of the events that match.
PARTIAL_HEADER = "X-Trailgrep-Partial"

#: The body fields each endpoint takes. Anything else is refused.
_QUERY_FIELDS = ("query", "index", "start", "end")
ACCEPTS = {
    "run": _QUERY_FIELDS + ("limit", "max_scan"),
    "validate": _QUERY_FIELDS,
    "suggest": ("query", "cursor", "index", "start", "end", "limit"),
    "histogram": _QUERY_FIELDS + ("buckets", "span_seconds", "max_scan"),
    "export": _QUERY_FIELDS + ("format", "fields", "columns", "limit", "max_scan", "raw_cells"),
    "jobs": _QUERY_FIELDS + ("limit", "max_scan"),
    "tail": ("query", "index", "after", "limit", "start"),
}
#: Another name a field goes by; it is not listed in `accepted`.
_ALIASES = {"indexes": "index"}

_INDEX_NAME = re.compile(r"_?[A-Za-z0-9*][A-Za-z0-9_.*\-]{0,254}\Z")
_SORT_STAGE = re.compile(r"\s*sort\b", re.I)
SORT_HINT = ("sort takes a field or an alias, not a function call; write "
             "`stats count() as n by x | sort -n`")


def register(router: Any) -> None:
    # The POST routes that only read name no audit action: the server records a query
    # that runs inside `app.query`, and does not record these paths as writes.
    run = "query:run"
    router.post("/v1/query", run_query, permission=run)
    router.post("/v1/query/validate", validate_query, permission=run)
    router.post("/v1/query/suggest", suggest_query, permission=run)
    router.post("/v1/query/histogram", query_histogram, permission=run)
    router.post("/v1/query/export", export_query, permission=run, audit="query.export")
    router.get("/v1/query/context", query_context, permission=run)
    # Polled every two seconds: the tail writes its own audit event, at most one a minute.
    router.get("/v1/query/tail", tail_query, permission=run)
    router.post("/v1/query/tail", tail_query, permission=run)
    router.post("/v1/query/jobs", create_job, permission=run, audit="query_job.create")
    router.get("/v1/query/jobs", list_jobs, permission=run)
    router.get("/v1/query/jobs/{id}", get_job, permission=run)
    router.delete("/v1/query/jobs/{id}", cancel_job, permission=run, audit="query_job.cancel")
    router.get("/v1/query/history", query_history, permission=run)


# --------------------------------------------------------------------------- request parts


def _body(request: Any, endpoint: str) -> Dict[str, Any]:
    """The JSON body, with every field checked against what the endpoint takes."""
    body = request.json_object()
    accepted = ACCEPTS[endpoint]
    for name in body:
        if name in accepted or _ALIASES.get(name) in accepted:
            continue
        raise ApiError.bad_request(
            "`%s` is not a field of this endpoint, so the request was not run. It takes: %s."
            % (name, ", ".join(accepted)), field=str(name), accepted=list(accepted))
    return body


def _text(body: Dict[str, Any]) -> str:
    """The query text as written. Left out or null is the empty query."""
    text = body.get("query")
    if text is None:
        return ""
    if not isinstance(text, str):
        raise ApiError.bad_request("`query` must be text: the query, for example "
                                   "`eventName:ConsoleLogin | stats count() by sourceIPAddress`.",
                                   field="query")
    if len(text) > MAX_QUERY_CHARS:
        raise ApiError.bad_request("`query` may be at most %d characters." % MAX_QUERY_CHARS,
                                   field="query")
    return text


def _whole(body: Dict[str, Any], name: str, default: Optional[int], minimum: int,
           maximum: Optional[int] = None) -> Optional[int]:
    """A whole number from the body. Like `Request.int_query`: too small is refused, too
    large is brought down to the maximum."""
    value = body.get(name)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApiError.bad_request("`%s` must be a whole number." % name, field=name)
    if value < minimum:
        raise ApiError.bad_request("`%s` must be at least %d." % (name, minimum), field=name)
    return value if maximum is None else min(value, maximum)


def _max_limit(app: Any) -> int:
    """The most events one query returns to this caller: the server's `query_max_limit`,
    which `app.query` applies. Read here so a cut result can say what cut it."""
    try:
        found = int((getattr(app, "config", None) or {}).get("query_max_limit", MAX_LIMIT))
    except (TypeError, ValueError):
        found = MAX_LIMIT
    return max(found, 1)


def _parse(text: str) -> Any:
    """The parsed query. One parse error gets a hint the parser does not give: a
    function call after `sort`, as in `sort -count()`."""
    from trailgrep.query import QueryError, parse
    try:
        return parse(text)
    except QueryError as err:
        at = getattr(err, "position", None)
        if isinstance(at, int) and 0 <= at < len(text) and text[at] == "(" \
                and _SORT_STAGE.match(text, text.rfind("|", 0, at) + 1):
            raise QueryError(SORT_HINT, at)
        raise


def _index_names(body: Dict[str, Any]) -> Optional[Tuple[str, ...]]:
    """The indexes the body's `index` (or `indexes`) names, or None when it has neither."""
    given = [name for name in ("index", "indexes") if body.get(name) is not None]
    if not given:
        return None
    if len(given) > 1:
        raise ApiError.bad_request("Send `index` or `indexes`, not both.", field="indexes")
    field = given[0]
    value = body.get("index") if field == "index" else body.get(field)
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        raise ApiError.bad_request(
            "`%s` must be an index name, a pattern such as aws-*, or a list of them." % field,
            field=field)
    names = []  # type: List[str]
    for item in items:
        for name in item.split(","):
            name = name.strip()
            if name and name not in names:
                names.append(name)
    if not names:
        raise ApiError.bad_request(
            "`%s` names no index. Leave it out to search every index you may read." % field,
            field=field)
    if len(names) > MAX_INDEX_NAMES:
        raise ApiError.bad_request("`%s` may name at most %d indexes." % (field, MAX_INDEX_NAMES),
                                   field=field)
    for name in names:
        if not _INDEX_NAME.match(name):
            raise ApiError.bad_request("%r in `%s` is not an index name or pattern." % (name, field),
                                       field=field)
    return tuple(names)


def _in_indexes(parsed: Any, names: Tuple[str, ...]) -> Tuple[str, Any]:
    """`(text, parsed)` of the query with `names` as its indexes: what the caller would
    have got by writing `_index=(a b)` at the front."""
    from trailgrep.query import format_query
    if parsed.indexes:
        raise ApiError.bad_request(
            "The query names its indexes (_index=%s) and the request has `index` as well. "
            "Use one or the other." % ",".join(str(name) for name in parsed.indexes),
            field="index")
    chosen = dataclasses.replace(parsed, indexes=tuple(names))
    text = format_query(chosen)
    if _parse(text) != chosen:  # never seen; it would be a search of the wrong indexes
        raise ApiError.bad_request("`index` cannot be combined with this query. Write "
                                   "_index=... at the front of the query instead.", field="index")
    return text, chosen


def _query(body: Dict[str, Any]) -> Tuple[str, Any]:
    """`(text, parsed)`: the query to run. The text is as written, except that an empty
    query is `*` and a query sent with `index` is written out with its indexes."""
    text = _text(body)
    parsed = _parse(text)
    names = _index_names(body)
    if names is not None:
        return _in_indexes(parsed, names)
    return (text if text.strip() else EVERYTHING), parsed


def _named_indexes(node: Any) -> Iterator[str]:
    """Every index name written in a query, its subqueries and `let` bindings included."""
    from trailgrep.query import ast
    if isinstance(node, (tuple, list)):
        for item in node:
            for name in _named_indexes(item):
                yield name
    elif dataclasses.is_dataclass(node) and not isinstance(node, type):
        if isinstance(node, ast.Query):
            for name in node.indexes or ():
                yield name
        for spec in dataclasses.fields(node):
            for name in _named_indexes(getattr(node, spec.name)):
                yield name


def _check_indexes(request: Any, parsed: Any) -> None:
    """Refuse a query that names an index outside the caller's scope. A pattern with `*`
    is left to `app.query`, which searches only what the caller may read."""
    for name in _named_indexes(parsed):
        if not isinstance(name, str) or "*" in name:
            continue
        if not request.access.allowed("query:run", name):
            raise ApiError.forbidden("The index %s is outside your data scope." % name,
                                     index=name)


def _prepare(app: Any, request: Any, endpoint: str,
             default_start: Any = None) -> Tuple[Dict[str, Any], str, Any, Optional[int], Optional[int]]:
    """`(body, text, parsed, start, end)` for an endpoint that runs a query."""
    body = _body(request, endpoint)
    text, parsed = _query(body)
    _check_indexes(request, parsed)
    begin = body.get("start")
    start, end = resolve_range(default_start if begin is None or begin == "" else begin,
                               body.get("end"), app.now())
    return body, text, parsed, start, end


# --------------------------------------------------------------------------- run, validate


def run_query(app: Any, request: Any) -> Any:
    """Run a query. `meta.more` is true when events that match are not in the answer;
    then a note says how many are shown. A table longer than the most one query may
    return is cut the same way, with `meta.truncated`."""
    app = _guarded(app)  # leaves out events whose deletion is pending
    body, text, parsed, start, end = _prepare(app, request, "run")
    most = _max_limit(app)
    asked = _whole(body, "limit", DEFAULT_LIMIT, 0)
    limit = min(asked, most)
    result = app.query(request, text, start, end, limit=limit,
                       max_scan=_whole(body, "max_scan", None, 1), source=request.source)
    service.get(app).remember(request.principal, text, body.get("start"), body.get("end"),
                              result.meta, request.source, "query", parsed)
    found = result.to_dict()
    meta = dict(found["meta"] or {})
    meta["more"] = bool(meta.get("more"))
    meta.setdefault("engine_queries", 0)
    notes = list(meta.get("notes") or [])
    events, rows = found["events"], found["rows"]
    if rows is not None and len(rows) > most:
        notes.append("The table has %d rows; only the first %d are shown. Use a query job or "
                     "an export for all of them." % (len(rows), most))
        found["rows"] = rows[:most]
        meta["more"] = meta["truncated"] = True
    elif events is not None and meta["more"] and events and not (meta.get("partial") and notes):
        # (A read the executor stopped early has its own note, which names what stopped
        # it.) Raising `limit` helps only when it was the limit that cut the result.
        can_raise = len(events) >= limit and limit < most
        notes.append("Only the first %d events are shown; narrow the time range%s." % (
            len(events), ", add a filter or raise `limit`" if can_raise else " or add a filter"))
    if events is not None and body.get("limit") is not None and asked > most:
        notes.append("`limit` was lowered from %d to %d, the most one query may return."
                     % (asked, most))
    meta["notes"] = notes
    found["meta"] = meta
    return found


def _plan(app: Any, request: Any, parsed: Any, start: Optional[int], end: Optional[int]
          ) -> Tuple[Dict[str, Any], Optional[List[str]]]:
    """`(plan, indexes)`. The plan says how `POST /v1/query` would run the query for this
    caller. `plan` is `engine` (the first stage is aggregated by the engine, which is
    what `pushdown` says too), `rows` (matching events are read and aggregated by the
    server) or `events`; `exact` says whether the engine answers the filter by itself.
    They come from the executor's own planner (`trailgrep.query.execute.explain`), run in
    the caller's data scope: a few small requests to the engine, no event read. A query
    with a subquery is not planned, since that would run the subquery. `indexes` are the
    indexes it would search, or None when the engine did not say."""
    from trailgrep.engine import EngineError
    from trailgrep.query import ast
    from trailgrep.query.provenance import walk
    plan = {"returns": "table" if any(_transforms(stage) for stage in parsed.stages)
            else "events", "plan": None, "exact": None, "pushdown": None, "profile": None,
            "engine_queries": 0, "notes": []}  # type: Dict[str, Any]
    names = None  # type: Optional[List[str]]
    caps = None
    try:
        searched = searched_indexes(app, request, parsed.indexes)
        names = [name for name, _ in searched]
        caps = shared_caps(app, searched)
    except EngineError:
        plan["notes"].append("The search engine did not answer, so the plan assumes the "
                             "profile full.")
    plan["profile"] = caps.profile if caps is not None else "full"
    if any(isinstance(node, ast.Subquery) for node in walk(parsed)):
        plan["notes"].append("The query has a subquery, which is run when the query runs, "
                             "so the plan is known only then.")
        return plan, names
    try:
        found = _explain(app, request, parsed, start, end)
    except EngineError as err:
        plan["notes"].append("The search engine did not answer (%s), so only the syntax "
                             "was checked." % err)
        return plan, names
    plan.update(plan=found["plan"], exact=found["exact"], pushdown=found["pushdown"],
                engine_queries=found["engine_queries"])
    plan["notes"].extend(note for note in found["notes"] if note not in plan["notes"])
    return plan, names


def _explain(app: Any, request: Any, parsed: Any, start: Optional[int], end: Optional[int]
             ) -> Dict[str, Any]:
    """`{"plan", "pushdown", "exact", "notes", "engine_queries"}` for a query without
    subqueries, as the planner of the executor says it for this caller. The planner runs
    where `app.query` runs the executor: inside the caller's data scope
    (`trailgrep.server.scoped.run_scoped`), so it sees the indexes, the restriction filter
    and the refusals a query would. Raises what the query would raise."""
    from trailgrep.query import Result, parse
    from trailgrep.query.execute import explain
    config = getattr(app, "config", None) or {}
    options = {"now": app.now(), "lookups": _lookup_tables(app)}  # type: Dict[str, Any]
    budget = config.get("query_max_scan")
    if isinstance(budget, int) and not isinstance(budget, bool) and budget > 0:
        options["max_scan"] = budget
    access = getattr(request, "access", None)
    context = getattr(getattr(app, "access", None), "context", None)
    if access is None and callable(context):
        access = context(request.principal)
    scope = getattr(access, "scope", None)
    if scope is None:
        if getattr(request.principal, "kind", None) == "system":
            # No data scope to apply (the test app): the planner is asked directly.
            return explain(parsed, app.engine, start, end, **options)
        from trailgrep.auth import DataScope
        scope = DataScope([])   # an access object without a data scope reads nothing
    from trailgrep.server.scoped import run_scoped
    if getattr(app, "applies_pending_exclusions", False):
        # As `app.query` does: what a pending deletion hides is left out of the plan too.
        from trailgrep import lifecycle
        options["exclusions"] = lambda names: lifecycle.exclusion_groups(names, app=app)
    asked = []  # type: List[Dict[str, Any]]

    def planned(query: Any, engine: Any, first: Any, last: Any, limit: int = 0,
                **given: Any) -> Any:
        found = explain(query, engine, first, last, **given)
        asked.append(found)
        result = Result()
        result.meta.update(found)
        return result

    meta = run_scoped(parsed, app.engine, scope, planned, start, end, limit=0, parse=parse,
                      **options).meta
    queries = sum(int(found["engine_queries"]) for found in asked)
    if "plan" in meta:   # the executor would run the whole query
        return {"plan": meta["plan"], "pushdown": bool(meta.get("pushdown")),
                "exact": bool(meta.get("exact")), "notes": list(meta.get("notes") or ()),
                "engine_queries": queries}
    # The data scope makes the server read the events and run the stages itself.
    return {"plan": "rows" if any(_transforms(stage) for stage in parsed.stages) else "events",
            "pushdown": False, "exact": all(found["exact"] for found in asked),
            "notes": list(meta.get("notes") or ()), "engine_queries": queries}


def _lookup_tables(app: Any) -> Any:
    """The uploaded lookup tables as the executor takes them, from the `lookups` service."""
    found = (getattr(app, "services", None) or {}).get("lookups")
    for name in ("query_tables", "tables"):
        method = getattr(found, name, None)
        if callable(method):
            return method()
    return found if isinstance(found, dict) else None


def _transforms(stage: Any) -> bool:
    from trailgrep.query import ast
    return ast.is_transforming(stage)


def _stage_name(stage: Any) -> str:
    """`stats`, `sort`, `where` ...: the stage as the query language names it."""
    name = type(stage).__name__.lower()
    return "rare" if name == "top" and getattr(stage, "rare", False) else name


def validate_query(app: Any, request: Any) -> Any:
    """Check a query without running it. A query that does not parse, or that names an
    index that does not exist, is a 400 `invalid_query` like `POST /v1/query`, with `ok`
    and `valid` false beside the error. Otherwise: the query as the formatter writes
    it, its stages, the indexes it would search and the plan: whether the engine
    aggregates the first stage (`plan` is `engine`, `pushdown` true) or the server reads
    the matching events (`rows`), and whether the engine answers the filter exactly.
    The plan is the one `POST /v1/query` would follow for this caller; working it out
    asks the engine a few small questions and reads no event. `index`, `start` and
    `end` are checked as `POST /v1/query` checks them (an index or a field outside the
    caller's data scope is a 403 here too), so a request that passes here is one that
    `POST /v1/query` accepts."""
    from trailgrep.query import QueryError, format_query

    def invalid(err: Exception) -> Any:
        refused = error_response(err)
        answer = dict(json.loads(bytes(refused.body).decode("utf-8")), ok=False, valid=False)
        return Response.json(answer, refused.status)
    body = _body(request, "validate")
    try:
        _, parsed = _query(body)
    except QueryError as err:
        return invalid(err)
    _check_indexes(request, parsed)
    start, end = resolve_range(body.get("start"), body.get("end"), app.now())
    try:
        plan, searched = _plan(app, request, parsed, start, end)
    except QueryError as err:
        return invalid(err)
    return {"ok": True, "valid": True, "error": None, "query": format_query(parsed),
            "stages": [_stage_name(stage) for stage in parsed.stages],
            "indexes": searched if searched is not None else list(parsed.indexes),
            "plan": plan}


# --------------------------------------------------------------------------- suggest, histogram


def suggest_query(app: Any, request: Any) -> Any:
    """Autocomplete at `cursor`. With `index`, fields and values come from those indexes,
    as if the text began with `_index=...`."""
    app = _guarded(app)  # leaves out events whose deletion is pending
    from trailgrep.queryapi.suggest import named_indexes
    body = _body(request, "suggest")
    text = _text(body)
    cursor = _whole(body, "cursor", len(text), 0, len(text))
    resolve_range(body.get("start"), body.get("end"), app.now())  # refuse a bad range now
    names = _index_names(body)
    if names is not None:
        written = named_indexes(text)
        if written:
            raise ApiError.bad_request(
                "The query names its indexes (_index=%s) and the request has `index` as well. "
                "Use one or the other." % ",".join(written), field="index")
        for name in names:
            if "*" not in name and not request.access.allowed("query:run", name):
                raise ApiError.forbidden("The index %s is outside your data scope." % name,
                                         index=name)
    api = service.get(app)
    return api.suggester.suggest(app, request, text, cursor, body.get("start"), body.get("end"),
                                 _whole(body, "limit", SUGGEST_LIMIT, 1),
                                 recent=api.recent_fields(request.principal),
                                 indexes=names or ())


def query_histogram(app: Any, request: Any) -> Any:
    """Counts over time for the query's filter. `buckets` is how many bars to aim for
    (60); `span_seconds` sets the bucket size outright. Without `start` the range is the
    last 24 hours, and without `end` it runs to now. With `start` of `all` the chart
    begins at the first matching event. `more` is true when the counts are short."""
    app = _guarded(app)  # leaves out events whose deletion is pending
    body, text, _, start, end = _prepare(app, request, "histogram", default_start="-24h")
    return charts.histogram(app, request, text, start, end,
                            _whole(body, "buckets", charts.DEFAULT_BARS, 1, charts.MAX_BARS),
                            _whole(body, "max_scan", None, 1),
                            span=_whole(body, "span_seconds", None, 1))


# --------------------------------------------------------------------------- export, context


def export_query(app: Any, request: Any) -> Any:
    """Stream the result as a file. The headers say whether it is cut, before the first
    byte: `X-Trailgrep-More` is `true`, `false` or `unknown` (see `trailgrep.queryapi.export`),
    `X-Trailgrep-Note` says what to do when it is not `false`, and `X-Trailgrep-Row-Cap` is the
    most rows any export holds. `X-Trailgrep-Partial` is `true` when the rows of the file
    are made from part of the events that match, because the search stopped early: a
    table is then built from the events that were read, so a count in it is short. It is
    absent from a file that holds the whole answer or its first rows. A download that
    breaks off is not that file: when a later page cannot be read in full and the headers
    did not say so, the server ends the transfer without finishing it, and the HTTP
    client reports an error. `max_scan` is the scan limit of each page of a query that
    is only a filter."""
    app = _guarded(app)  # leaves out events whose deletion is pending
    body, text, parsed, start, end = _prepare(app, request, "export")
    cap = settings.load(app)["export_max_rows"]
    # The event fields to write. `columns` is the web app's name for `fields`: the
    # columns of its table, which may be none chosen yet (then every field is written).
    named = "fields" if body.get("fields") is not None else "columns"
    fields = body.get("fields") if named == "fields" else body.get("columns")
    if named == "columns" and fields == []:
        fields = None
    if fields is not None and (not isinstance(fields, list) or not fields or not all(
            isinstance(name, str) and name for name in fields)):
        raise ApiError.bad_request("`%s` must be a list of field names." % named, field=named)
    fmt = body.get("format", "csv")
    if not isinstance(fmt, str):
        raise ApiError.bad_request("`format` must be csv or jsonl.", field="format")
    found = exporter.export(
        app, request, text, start, end, fmt.lower(), _whole(body, "limit", cap, 1, cap),
        fields=fields, raw_cells=bool(body.get("raw_cells")),
        max_scan=_whole(body, "max_scan", None, 1))
    service.get(app).remember(request.principal, text, body.get("start"), body.get("end"),
                              None, request.source, "export", parsed)
    name = "trailgrep-export-%s.%s" % (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(app.now())),
                                    found.extension)
    response = Response.stream(found.chunks, found.content_type, name)
    response.headers.append(("X-Trailgrep-Row-Cap", str(cap)))
    response.headers.append(("X-Trailgrep-More", "unknown" if found.more is None
                             else "true" if found.more else "false"))
    if found.note:
        response.headers.append(("X-Trailgrep-Note", found.note))
    if getattr(found, "partial", False):
        # The rows are made from part of the events that match: not the first rows of
        # the answer, which `X-Trailgrep-More` alone would say.
        response.headers.append((PARTIAL_HEADER, "true"))
    return response


def query_context(app: Any, request: Any) -> Any:
    """The events around one event. `index` narrows the search to one index; without it
    every index the caller may read is searched for the event and its neighbours."""
    app = _guarded(app)  # leaves out events whose deletion is pending
    index = request.str_query("index") or None
    event_id = request.str_query("event_id")
    if not event_id:
        raise ApiError.bad_request("`event_id` is required: the `_id` of the event.",
                                   field="event_id")
    if index is not None and not request.access.allowed("query:run", index):
        raise ApiError.forbidden("The index %s is outside your data scope." % index, index=index)
    window = around_events
    before, after = request.str_query("before"), request.str_query("after")
    found = window.around(
        app, request, index, event_id,
        before=duration_seconds(before, "before", window.DEFAULT_WINDOW, window.MAX_WINDOW),
        after=duration_seconds(after, "after", window.DEFAULT_WINDOW, window.MAX_WINDOW),
        fields=request.list_query("fields"),
        limit=request.int_query("limit", window.DEFAULT_LIMIT, 1, window.MAX_LIMIT))
    found["before"], found["after"] = before or "5m", after or "5m"   # as the caller wrote
    return found


# --------------------------------------------------------------------------- live tail


def tail_query(app: Any, request: Any) -> Any:
    """Live tail: the events that match a filter as they are ingested. Without `after`
    the answer holds the newest `limit` events (50; at most 500), oldest first, and a
    cursor in `next`. Send that cursor as `after` every `poll_after_ms` for the events
    ingested since, each exactly once and in ingest order. `more` is true when further
    ones wait; `after=latest` starts again at the newest. The query is a filter: no
    stages after a `|`. `start` limits the tail to events whose own time is not older."""
    app = _guarded(app)  # leaves out events whose deletion is pending
    accepted = ACCEPTS["tail"]
    if request.method == "GET":
        body = {}  # type: Dict[str, Any]
        for name, value in request.query.items():
            if name not in accepted and _ALIASES.get(name) not in accepted:
                raise ApiError.bad_request(
                    "`%s` is not a parameter of this endpoint, so the request was not run. "
                    "It takes: %s." % (name, ", ".join(accepted)), field=str(name),
                    accepted=list(accepted))
            body[name] = value
        if "limit" in body:
            body["limit"] = request.int_query("limit", live.DEFAULT_LIMIT, 1)
    else:
        body = _body(request, "tail")
    text, parsed = _query(body)
    _check_indexes(request, parsed)
    from trailgrep.query import ast
    from trailgrep.query.provenance import walk
    if parsed.stages or parsed.lets or any(
            isinstance(node, (ast.Subquery, ast.InSet, ast.TableVar, ast.Var, ast.ToScalar))
            for node in walk(parsed)):
        raise ApiError.bad_request(
            "Live tail shows events as they arrive, so it takes a filter only: no stages "
            "after a |, no subquery and no let. Remove everything from the first | on, or "
            "run the whole query as a search (POST /v1/query, the search page), which "
            "aggregates.", "unsupported_query", field="query")
    after = body.get("after")
    if after is not None and not isinstance(after, str):
        raise ApiError.bad_request("`after` must be the `next` of the answer before, or "
                                   "latest.", "invalid_cursor", field="after")
    written = body.get("start")
    start, _ = resolve_range(None if written == "" else written, None, app.now())
    engine_names = [engine_name for _, engine_name
                    in searched_indexes(app, request, parsed.indexes)]
    limit = _whole(body, "limit", live.DEFAULT_LIMIT, 1, live.MAX_LIMIT)
    return service.get(app).tail.poll(request, text, parsed, after, limit, start, written,
                                      engine_names)


# --------------------------------------------------------------------------- jobs


def create_job(app: Any, request: Any) -> Any:
    body, text, parsed, start, end = _prepare(app, request, "jobs")
    api = service.get(app)
    job = api.jobs.create(request.principal, text, start, end, _whole(body, "limit", None, 1),
                          _whole(body, "max_scan", None, 1), request.source)
    api.remember(request.principal, text, body.get("start"), body.get("end"), None,
                 request.source, "job", parsed)
    return Response.json(job, 202, [("Location", "/v1/query/jobs/%s" % job["job_id"])])


def list_jobs(app: Any, request: Any) -> Any:
    return service.get(app).jobs.list(request.principal, request.int_query("limit", 50, 1, 500),
                                      request.str_query("cursor"))


def get_job(app: Any, request: Any) -> Any:
    from trailgrep.queryapi.jobs import DEFAULT_PAGE, MAX_PAGE
    return service.get(app).jobs.get(request.principal, request.params["id"],
                                     request.int_query("offset", 0, 0),
                                     request.int_query("limit", DEFAULT_PAGE, 1, MAX_PAGE))


def cancel_job(app: Any, request: Any) -> Any:
    """Stops a queued or running job: `cancelled` is true and it stays listed as
    cancelled until it expires. A job that had already ended is removed with its rows:
    `cancelled` is false and `removed` true."""
    return service.get(app).jobs.cancel(request.principal, request.params["id"])


# --------------------------------------------------------------------------- history


def query_history(app: Any, request: Any) -> Any:
    """The caller's own recent queries, newest first. It needs only `query:run`: history
    belongs to whoever ran the queries."""
    return service.get(app).history.list(request.principal,
                                         request.int_query("limit", 50, 1, 500),
                                         request.str_query("cursor"))
