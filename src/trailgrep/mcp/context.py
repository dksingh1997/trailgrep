"""What a tool handler is given: the caller, their permissions and the one way to read events.

    ctx.query(text, start, end, limit=100)      # app.query as the caller, source "mcp"
    ctx.explain(text, start, end)               # how the executor would run it, unrun
    ctx.times(args)                             # (start, end) in epoch seconds
    ctx.allowed("cases:write")                  # the caller's permissions
    ctx.indexes()                               # the indexes the caller may read
    ctx.keep(rows, columns, meta, ...)          # store a result for paging: its id
    ctx.kept(result_id)                         # that result, for the same caller and scope
    ctx.runner()                                # app.query as the caller, for a service
    ctx.api("GET", "/v1/usage/quote", query)    # one route of the API, as the caller

`ctx.query` is the path from a tool to events. It calls `app.query` with the caller's
request, so the allowed indexes, the row restriction and the masked fields of the
caller's roles apply to every tool without any tool knowing about them. `ctx.api` runs a
route of the API with the caller's principal and access, so the route's permission is
checked against the caller's role and a route that reads events does it through
`app.query` under the same data scope.

A result that is stored for paging (`ctx.keep`) was read under the data scope of the
call that stored it. `ctx.kept` gives it back only to a call of the same caller whose
data scope is the same (`ctx.scope_mark`), so rows never outlive the scope they were
read under: after a change of the caller's roles the query is run again.

Errors the agent can fix are raised as `ToolError` with a hint. A query error keeps the
parser's character position.
"""

import secrets
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from trailgrep.api import ApiError
from trailgrep.core.timeutil import TimeError, parse_time
from trailgrep.query import QueryError, parse
from trailgrep.queryapi import held

from .registry import ToolError
from .render import DEFAULT_LIMIT

__all__ = ["ToolContext", "Cancelled", "DEFAULT_START", "MAX_SCAN", "iso"]

DEFAULT_START = "-24h"
#: Hits one tool query may read from the engine. The server may lower it for the caller.
MAX_SCAN = 200000
_TIME_HINT = ("Use RFC 3339 (2026-12-24T10:00:00Z) or a relative time: -15m, -24h, -7d, now.")


class Cancelled(Exception):
    """The client cancelled the request. No response is sent."""


def _refusal(err: Any) -> Optional[ToolError]:
    """A 403 or a 400 of the server as an error the agent can act on, else None."""
    if err.status == 403:
        return ToolError(err.message, code="forbidden",
                         hint="The query reads an index or a field your role does not "
                              "allow. list_indexes shows what you can read; remove the "
                              "masked field from the query.")
    if err.status == 400:
        details = getattr(err, "details", None)
        return ToolError(err.message, code=err.code,
                         position=details.get("position") if isinstance(details, dict) else None,
                         hint="Correct the argument and call the tool again.")
    return None


def _lookup_tables(app: Any) -> Any:
    """The lookup tables by name, as `app.query` hands them to the executor."""
    services = getattr(app, "services", None)
    service = services.get("lookups") if hasattr(services, "get") else None
    if service is None:
        return None
    for name in ("query_tables", "tables"):
        method = getattr(service, name, None)
        if callable(method):
            return method()
    return service if isinstance(service, Mapping) else None


def _shown_plan(meta: Dict[str, Any], result: Any) -> Dict[str, Any]:
    """The executor's account of a plan in the form `ToolContext.explain` returns it.
    `result` is what `run_scoped` returned; when the scope made it read the events
    itself, its `meta` is the server's own and holds no `plan`."""
    from trailgrep.server.scoped import SYSTEM_INDEXES
    written = dict((engine, name) for name, engine in SYSTEM_INDEXES.items())
    plan = meta.get("plan")
    if plan not in ("engine", "rows", "events"):
        plan = "events" if getattr(result, "columns", None) is None else "rows"
    return {"plan": plan, "pushdown": bool(meta.get("pushdown")),
            "exact": bool(meta.get("exact")),
            "indexes": [written.get(name, name) for name in meta.get("indexes") or ()],
            "notes": [str(note) for note in meta.get("notes") or ()],
            "engine_queries": int(meta.get("engine_queries") or 0)}


def iso(epoch: Optional[float]) -> Optional[str]:
    """Epoch seconds as RFC 3339 with whole seconds; None stays None."""
    if epoch is None:
        return None
    return datetime.fromtimestamp(float(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pointer(text: str, position: Optional[int]) -> Optional[str]:
    """The part of the query around an error position, with a mark under the character."""
    if position is None or position < 0 or position > len(text):
        return None
    first = max(position - 30, 0)
    last = min(position + 30, len(text))
    piece = text[first:last].replace("\n", " ")
    return "%s\n%s^" % (piece, " " * (position - first))


def query_error(text: str, err: QueryError) -> ToolError:
    position = getattr(err, "position", None)
    message = getattr(err, "message", None) or str(err)
    details = {}  # type: Dict[str, Any]
    near = _pointer(text, position)
    if near:
        details["near"] = near
    return ToolError(
        "The query does not parse: %s" % message, code="invalid_query", position=position,
        hint="Fix the query at the marked position and call the tool again. "
             "get_docs(section=\"syntax\") has the grammar and get_docs(section=\"mistakes\") "
             "the common errors. The time range goes in start and end, not in the query.",
        **details)


class ToolContext(object):
    def __init__(self, app: Any, request: Any, cache: Any,
                 cancelled: Optional[Callable[[], bool]] = None):
        self.app = app
        self.request = request
        self.principal = getattr(request, "principal", None)
        self.access = getattr(request, "access", None)
        self.cache = cache
        self._cancelled = cancelled
        #: The byte limit of this call's result. The server sets it from the tool.
        self.limit = DEFAULT_LIMIT
        #: Every query this call ran: text, range and counts. Goes into the audit detail.
        self.queries = []  # type: List[Dict[str, Any]]
        #: Recorded as the source of every query: "mcp", or "agent" for the AI analyst.
        self.source = "mcp"

    # -- caller ---------------------------------------------------------------------

    def now(self) -> float:
        return float(self.app.now())

    @property
    def owner(self) -> str:
        """Who a stored result belongs to."""
        principal = self.principal
        return str(getattr(principal, "id", None) or "anonymous")

    def allowed(self, permission: str, resource: Any = None) -> bool:
        access = self.access
        if access is None:
            return False
        try:
            return bool(access.allowed(permission, resource))
        except TypeError:
            return bool(access.allowed(permission))

    def require(self, permission: str) -> None:
        if not self.allowed(permission):
            raise ToolError("Your role does not allow this: it needs the permission %s."
                            % permission, code="forbidden",
                            hint="Ask an administrator for a role with %s, or continue "
                                 "without this tool." % permission)

    def check_cancelled(self) -> None:
        if self._cancelled is not None and self._cancelled():
            raise Cancelled()

    # -- data scope -----------------------------------------------------------------

    @property
    def scope(self) -> Any:
        return getattr(self.access, "scope", None)

    @property
    def scope_mark(self) -> str:
        """The mark of the data scope this call reads under (`trailgrep.queryapi.held`):
        equal for two calls exactly when their scopes have the same rules. A call with
        no scope object (the system principal) has one fixed mark. A scope that cannot
        be read gets a mark of its own each time, which is equal to no other."""
        scope = self.scope
        if scope is None:
            return held.NO_CONTROL
        return held.digest(scope) or "scope:unreadable:" + secrets.token_hex(8)

    def keep(self, records: Any, columns: Any, meta: Optional[Dict[str, Any]] = None,
             query: str = "", start: Any = None, end: Any = None,
             is_table: bool = False) -> str:
        """Store rows this call read, for paging with `fetch_results`: the result's id."""
        return self.cache.put(self.owner, records, columns, meta, query, start, end, is_table,
                              scope=self.scope_mark)

    def kept(self, result_id: Any) -> Any:
        """A stored result, or None when it is gone, belongs to another caller or was
        read under another data scope than this call's."""
        return self.cache.get(self.owner, result_id, scope=self.scope_mark)

    def index_scope(self, name: str) -> Any:
        scope = self.scope
        if scope is None:
            return None
        try:
            return scope.for_index(name)
        except Exception:  # noqa: BLE001 - a scope that cannot answer allows nothing
            return False

    def readable(self, name: str) -> bool:
        index_scope = self.index_scope(name)
        if index_scope is None:
            return True  # no scope object: the test double that allows everything
        if index_scope is False:
            return False
        return bool(getattr(index_scope, "allowed", False))

    def indexes(self) -> List[str]:
        """The engine's indexes the caller may read, sorted. System indexes are left out;
        they are reached by name (`_index=_audit`) when the caller's role allows."""
        try:
            names = list(self.app.engine.list_indexes())
        except Exception as err:  # noqa: BLE001
            raise ToolError("The search engine did not answer: %s" % (err,),
                            code="engine_unavailable",
                            hint="Try again in a moment.")
        # The engine keeps the built-in indexes under plain names (`audit` for `_audit`).
        from trailgrep.server.scoped import SYSTEM_INDEXES
        reserved = set(SYSTEM_INDEXES.values())
        out = []
        for item in names:
            name = item.get("name") if isinstance(item, dict) else item
            if isinstance(name, str) and not name.startswith("_") and name not in reserved \
                    and self.readable(name):
                out.append(name)
        return sorted(out)

    def masked(self, index: str, event: Dict[str, Any]) -> Dict[str, Any]:
        """An event from a stored record (an alert sample) with the caller's masked fields
        removed. Events from `ctx.query` are already masked by the server."""
        index_scope = self.index_scope(index) if index else None
        mask = getattr(index_scope, "mask_event", None)
        if callable(mask):
            try:
                return mask(event)
            except Exception:  # noqa: BLE001
                return {}
        return event

    # -- time -----------------------------------------------------------------------

    def time(self, value: Any, name: str, upper: bool = False) -> Optional[int]:
        if value is None or value == "":
            return None
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise ToolError("`%s` is not a time." % name, hint=_TIME_HINT, code="invalid_time")
        try:
            moment = parse_time(value, datetime.fromtimestamp(self.now(), timezone.utc))
        except (TimeError, ValueError, OverflowError):
            raise ToolError("`%s` is not a time: %r." % (name, value), hint=_TIME_HINT,
                            code="invalid_time")
        stamp = moment.timestamp()
        whole = int(stamp)
        if upper and stamp > whole:
            whole += 1
        return whole

    def times(self, args: Dict[str, Any], default_start: Optional[str] = DEFAULT_START,
              default_end: Optional[str] = "now") -> Tuple[Optional[int], Optional[int]]:
        """`(start, end)` in epoch seconds from the `start` and `end` arguments."""
        start = self.time(args.get("start") or default_start, "start")
        end = self.time(args.get("end") or default_end, "end", upper=True)
        if start is not None and end is not None and start >= end:
            raise ToolError("`start` must be before `end`.", code="invalid_time",
                            hint="Swap them, or widen the range. " + _TIME_HINT)
        return start, end

    # -- events ---------------------------------------------------------------------

    def parse(self, text: Any) -> Any:
        if not isinstance(text, str) or not text.strip():
            raise ToolError("Write a query.", code="invalid_query",
                            hint="A query is a filter and optional stages, for example: "
                                 "ecs.user.name=alice | stats count() by ecs.event.action")
        try:
            return parse(text)
        except QueryError as err:
            raise query_error(text, err)

    def query(self, text: str, start: Optional[int], end: Optional[int], limit: int = 100,
              max_scan: Optional[int] = None, after: Any = None) -> Any:
        """Run a query as the caller and return the `trailgrep.query.Result`. `after` is
        the `cursor` of an earlier result of the same query and range: the events that
        follow it are returned, inside the same data scope."""
        self.check_cancelled()
        self.parse(text)
        record = {"query": text, "start": iso(start), "end": iso(end)}  # type: Dict[str, Any]
        self.queries.append(record)
        try:
            result = self.app.query(self.request, text, start, end, limit=limit,
                                    max_scan=max_scan if max_scan is not None else MAX_SCAN,
                                    source=self.source,
                                    **({} if after is None else {"after": after}))
        except QueryError as err:
            record["error"] = str(err)
            raise query_error(text, err)
        except ApiError as err:
            record["error"] = err.message
            raise _refusal(err) or err
        meta = result.meta or {}
        record["matched"] = meta.get("matched")
        if "at_least" in meta:
            record["at_least"] = meta["at_least"]  # no count: a `head` stopped the read
        record["scanned"] = meta.get("scanned")
        record["partial"] = bool(meta.get("partial"))
        self.check_cancelled()
        return result

    def explain(self, text: str, start: Optional[int], end: Optional[int]) -> Dict[str, Any]:
        """How the server would run this query for the caller, without running it:

            {"plan": "engine" | "rows" | "events", "pushdown": bool, "exact": bool,
             "indexes": [...], "notes": [...], "engine_queries": int}

        The answer is `trailgrep.query.execute.explain`, the executor's own account of what
        `execute` does with the same arguments, asked inside the caller's data scope the
        way `app.query` asks `execute` (`trailgrep.server.scoped.run_scoped`). So the indexes
        are the ones this caller reads, the restriction filter of their role is part of
        the filter, and a scope that makes the server read the events itself (roles that
        restrict the indexes in different ways, a hidden field with a free-text term)
        gives `plan: rows` with the server's note and `scoped: True`. `indexes` holds the
        names as the caller writes them.

        No event is read and nothing is aggregated; the executor asks the engine a few
        small questions about the fields. A subquery is run, as its result is part of
        the filter. Events waiting for a deletion are left out by `app.query` with an
        extra filter that is not part of the query explained here. The call is recorded
        with the queries of the tool call, marked `explain`.
        """
        self.check_cancelled()
        parsed = self.parse(text)
        record = {"query": text, "start": iso(start), "end": iso(end),
                  "explain": True}  # type: Dict[str, Any]
        self.queries.append(record)
        try:
            found = self._explained(parsed, start, end)
        except QueryError as err:
            record["error"] = str(err)
            raise query_error(text, err)
        except ApiError as err:
            record["error"] = err.message
            if err.status == 403:
                self._denied(text, err)
            raise _refusal(err) or err
        self.check_cancelled()
        return found

    def _explained(self, parsed: Any, start: Optional[int], end: Optional[int]) -> Dict[str, Any]:
        from trailgrep.query import Result
        from trailgrep.query.execute import explain
        app = self.app
        options = {"max_scan": MAX_SCAN, "lookups": _lookup_tables(app),
                   "now": self.now()}  # type: Dict[str, Any]
        scope = self.scope
        if scope is None and getattr(self.principal, "kind", None) == "system":
            # The test double that allows everything; the server gives every caller a scope.
            return _shown_plan(explain(parsed, app.engine, start, end, **options), None)
        if scope is None:  # as in `app.query`: an access without a data scope reads nothing
            from trailgrep.auth import DataScope
            scope = DataScope([])
        from trailgrep.server.scoped import run_scoped
        asked = []  # type: List[Dict[str, Any]]

        def planned(query: Any, engine: Any, first: Any, last: Any, limit: int = 0,
                    **more: Any) -> Any:
            """`execute` as `run_scoped` calls it, answering with the plan and no event."""
            asked.append(explain(query, engine, first, last, **more))
            return Result(events=[], meta=asked[-1])

        result = run_scoped(parsed, app.engine, scope, planned, start, end, parse=parse,
                            **options)
        meta = result.meta or {}
        found = _shown_plan(meta, result)
        if "plan" not in meta:
            # The scope made the server scan each group of indexes and run the stages
            # itself. Its `exact` is about the result; the filter is the engine's only
            # where every scan's was.
            found["scoped"] = True
            found["exact"] = found["exact"] and all(bool(item.get("exact")) for item in asked)
        return found

    def _denied(self, text: str, err: Any) -> None:
        """The audit event `app.query` writes when the data scope refuses a query."""
        audit = getattr(self.app, "audit", None)
        if not callable(audit):
            return
        reason = getattr(err, "audit_reason", None) or err.message
        try:
            audit(self.request, "access.denied", None,
                  {"reason": reason, "query": text, "source": self.source}, "denied")
        except Exception:  # noqa: BLE001 - the refusal is what the caller must get
            pass

    def runner(self) -> Callable[..., Any]:
        """`app.query` bound to the caller in the form a service takes it,
        `run(text, start, end, limit, max_scan=None)`, the way the API routes bind it
        for the same service. Each query is recorded like one of `ctx.query`. An error
        is raised as it is: the service decides what a query that failed means."""
        def run(text: str, start: Optional[int], end: Optional[int], limit: int,
                max_scan: Optional[int] = None) -> Any:
            self.check_cancelled()
            record = {"query": text, "start": iso(start), "end": iso(end)}  # type: Dict[str, Any]
            self.queries.append(record)
            try:
                result = self.app.query(self.request, text, start=start, end=end, limit=limit,
                                        max_scan=max_scan, source=self.source)
            except Exception as err:  # noqa: BLE001 - recorded, then left to the service
                record["error"] = str(getattr(err, "message", None) or err)
                raise
            meta = getattr(result, "meta", None) or {}
            record["matched"] = meta.get("matched")
            if "at_least" in meta:
                record["at_least"] = meta["at_least"]  # as in `query`
            record["scanned"] = meta.get("scanned")
            record["partial"] = bool(meta.get("partial"))
            return result
        return run

    def hidden_field(self) -> Optional[Callable[[str], bool]]:
        """A test that says whether the caller's role masks a field, or None when it
        masks none. A service leaves such fields out of the queries it writes; the
        server refuses a query that names one either way."""
        scope = self.scope
        if scope is None:
            return None
        try:
            globs = list(scope.masked_fields)
        except Exception:  # noqa: BLE001 - nothing extra to leave out; the server still masks
            return None
        if not globs:
            return None
        from trailgrep.auth.globs import field_masked_by
        return lambda field: field_masked_by(globs, field)

    def api(self, method: str, path: str, query: Optional[Dict[str, Any]] = None,
            body: Any = None) -> Any:
        """Run one route of this server's API as the caller and return its JSON.

        The router checks the route's permission against the caller's role, and the
        handler sees the caller's principal, access and source, so a tool built on a
        route can do nothing the caller could not do with the same key over HTTP. A
        refusal the agent can act on (400, 403, 404, 409, 429) is a `ToolError`.
        """
        import json
        import urllib.parse

        from trailgrep.api.http import Request
        from trailgrep.api.router import dispatch
        self.check_cancelled()
        router = getattr(self.app, "router", None)
        try:
            router.match(method, path)
        except Exception:  # noqa: BLE001 - no router, or a server without this route
            raise ToolError("This server does not serve %s %s, so the tool cannot run "
                            "here." % (method, path), code="not_available",
                            hint="Continue without this tool.")
        pairs = [(name, value) for name, value in sorted((query or {}).items())
                 if value is not None]
        url = path + ("?" + urllib.parse.urlencode(pairs) if pairs else "")
        request = Request.build(method, url, json_body=body, principal=self.principal,
                                access=self.access)
        request.source = self.source
        response = dispatch(self.app, router, request, getattr(self.app, "log", None))
        raw = response.data()
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else None
        except (ValueError, UnicodeDecodeError):
            payload = None
        self.check_cancelled()
        if response.status < 400:
            return payload
        error = payload.get("error") if isinstance(payload, dict) else None
        error = error if isinstance(error, dict) else {}
        message = str(error.get("message") or "The server refused the request.")
        if response.status >= 500:
            raise RuntimeError("%s %s answered %d: %s" % (method, path, response.status,
                                                         message))
        code = {403: "forbidden", 404: "not_found"}.get(
            response.status, str(error.get("code") or "invalid_request"))
        hint = {403: "Your role does not allow this. Continue without it, or ask an "
                     "administrator for the permission the message names.",
                404: "Check the id.",
                429: "Wait for the running work to finish and call the tool again."}.get(
            response.status, "Correct the argument%s and call the tool again."
            % (" `%s`" % error["field"] if error.get("field") else ""))
        raise ToolError(message, code=code, hint=hint)

    def stamp(self, epoch: Optional[float]) -> Optional[str]:
        return iso(epoch)

    def now_text(self) -> str:
        return iso(self.now()) or ""
