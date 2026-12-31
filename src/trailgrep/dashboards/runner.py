"""Run a dashboard: fill in its variables, run every panel, return chart-ready data.

- Every query goes through `app.query` as the caller, so the caller's data scope applies.
- At most `workers` panel queries run at once.
- One panel that fails (a query that does not parse, an index the caller may not read)
  comes back with `status: "error"` and the reason; the others are not affected.
- Results are kept for `cache_seconds`, keyed by the query text after substitution, its
  time range, the row limit and the caller's data scope. Two callers share an entry
  only when their scopes are the same. A relative range (`-24h` to `now`) is anchored
  to the start of the current `cache_seconds` window so that it can be shared at all.
  A caller whose scope cannot be told shares with nobody.
- A panel says `partial: true` with its `notes` when the query reported a result that
  does not cover everything, and `needs` when it is empty for want of something this
  server does not have (today: a GeoIP database, for a panel on `ecs.*.geo.*`).
- A panel reads at most `PANEL_ROWS` events. When more match, `meta.more` is true and
  the table says `truncated` with how many there are (`trailgrep.dashboards.shape`). A
  single number over events is never the events that were read: when the engine did
  not count the matches, the same query is run again as a count (`... | count`).
- A variable says the same of its choices: `partial` with `notes` when its query was
  stopped by a limit, `truncated` when it has more values than are listed.
"""

import collections
import concurrent.futures
import json
import re
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.query import QueryError, parse
from trailgrep.store import ValidationError, timestamp

from .model import clean_selection, render_as, resolve_range
from .shape import events_counted, shape, whole_number
from .variables import ALL, VariableError, references, substitute

__all__ = ["Runner", "describe_error", "scope_key", "geoip_configured", "needs_of",
           "PANEL_ROWS", "PANEL_ROWS_VARIABLE", "VARIABLE_OPTIONS",
           "VARIABLE_OPTIONS_VARIABLE"]

DEFAULT_WORKERS = 4
CACHE_SECONDS = 30
CACHE_ENTRIES = 500
#: The most events one panel reads: `TRAILGREP_DASHBOARD_PANEL_EVENTS`, from 100 to
#: 100,000. The server's `query_max_limit` holds every query as well, so a panel never
#: reads more than that either. A panel over more matching events says so (`meta.more`,
#: `truncated`), and its number is counted by the query, not from the events it read.
PANEL_ROWS_VARIABLE = "TRAILGREP_DASHBOARD_PANEL_EVENTS"
DEFAULT_PANEL_ROWS = 2000
PANEL_ROWS_RANGE = (100, 100000)
PANEL_ROWS: int = whole_number(PANEL_ROWS_VARIABLE, DEFAULT_PANEL_ROWS, *PANEL_ROWS_RANGE)
#: The most choices a variable lists from its query:
#: `TRAILGREP_DASHBOARD_VARIABLE_OPTIONS`, from 10 to 10,000. A query that returns more
#: values says so on the variable (`truncated`, `total_options`).
VARIABLE_OPTIONS_VARIABLE = "TRAILGREP_DASHBOARD_VARIABLE_OPTIONS"
DEFAULT_VARIABLE_OPTIONS = 500
VARIABLE_OPTIONS_RANGE = (10, 10000)
VARIABLE_OPTIONS: int = whole_number(VARIABLE_OPTIONS_VARIABLE, DEFAULT_VARIABLE_OPTIONS,
                                     *VARIABLE_OPTIONS_RANGE)


def _iso(epoch: float) -> str:
    return timestamp(epoch)[:19] + "Z"


def scope_key(request: Any) -> Optional[str]:
    """What a caller may read, as a text two callers share only when it is the same.

    None when that cannot be told (no data scope that can be described and no caller with
    an id): such a result is never kept, so it can never be handed to somebody else.
    """
    access = getattr(request, "access", None)
    scope = getattr(access, "scope", None)
    to_dict = getattr(scope, "to_dict", None)
    if callable(to_dict):
        try:
            return "scope:" + json.dumps(to_dict(), sort_keys=True, default=str)
        except Exception:  # noqa: BLE001 - a scope that cannot be described is not shared
            pass
    principal = getattr(request, "principal", None)
    if principal is None and getattr(request, "kind", None) and hasattr(request, "id"):
        principal = request                 # called with a bare principal
    ident = getattr(principal, "id", None)
    if isinstance(ident, str) and ident:
        # No scope to compare: share with nobody but the same caller.
        return "principal:%s:%s" % (getattr(principal, "kind", ""), ident)
    return None


_GEO_FIELD = re.compile(r"\becs\.(?:[A-Za-z0-9_*]+\.)*geo\b")
_META_KEYS = ("exact", "approximate", "partial", "more", "matched", "scanned", "notes")


def geoip_configured(app: Any) -> Optional[bool]:
    """Whether this server has a GeoIP database, as its services say. None when no
    service can tell, so nothing is claimed either way.

    The enrichment service is asked when there is one. Otherwise the lookup tables are:
    a GeoIP database is a MaxMind file, or a table named `geoip...`.
    """
    services = getattr(app, "services", None) or {}
    try:
        enrich = services.get("enrich")
        asked = getattr(enrich, "geoip_configured", None) if enrich is not None else None
        if callable(asked):
            return bool(asked())
        lookups = services.get("lookups")
        listing = getattr(lookups, "list", None) if lookups is not None else None
        if not callable(listing):
            return None
        for info in listing():
            name = str(info.get("name") or "").lower().replace("-", "").replace("_", "")
            if "mmdb" in (info.get("kind"), info.get("format")) or "geoip" in name:
                return True
        return False
    except Exception:  # noqa: BLE001 - a hint must never break a panel
        return None


def needs_of(app: Any, query: Any) -> Optional[Dict[str, Any]]:
    """What a panel needs that this server does not have, or None. Today: a panel that
    reads `ecs.*.geo.*` fields needs a GeoIP database, and without one it stays empty.
    The page shows this in place of "No data", so the runner gives it for empty panels
    only."""
    if not isinstance(query, str) or not _GEO_FIELD.search(query):
        return None
    if geoip_configured(app) is not False:
        return None
    return {"code": "geoip_database",
            "message": "Needs a GeoIP database. Without one, events carry no location, "
                       "so this panel stays empty.",
            "action": "Set up", "setup": "lookups"}


def describe_error(err: BaseException, log: Any = None) -> Dict[str, Any]:
    """An exception as the `error` object of a panel or a variable."""
    if isinstance(err, QueryError):
        return {"code": "invalid_query", "message": err.message,
                "position": getattr(err, "position", None)}
    to_dict = getattr(err, "to_dict", None)
    if callable(to_dict) and isinstance(getattr(err, "status", None), int):
        try:
            found = to_dict().get("error")
            if isinstance(found, dict) and found.get("message"):
                out = dict(found)
                out.setdefault("code", "error")
                out.setdefault("position", None)
                return out
        except Exception:  # noqa: BLE001
            pass
    if callable(log):
        log("dashboards: a panel failed: %s: %s" % (type(err).__name__, err))
    return {"code": "internal_error", "position": None,
            "message": "This panel could not be run (%s). The details are in the server "
                       "log." % type(err).__name__}


def _count_of(result: Any) -> Optional[int]:
    """The number a `... | count` query returned, or None when its answer is not one
    whole number (then the events that were read stay the number, marked as a lower
    bound)."""
    rows = getattr(result, "rows", None) or []
    if getattr(result, "columns", None) is None or len(rows) != 1 or len(rows[0]) != 1:
        return None
    value = rows[0][0]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


class _Cache(object):
    """A small time-limited cache, safe to use from several threads."""

    def __init__(self, seconds: float, entries: int):
        self.seconds = seconds
        self.entries = entries
        self._lock = threading.Lock()
        self._items = collections.OrderedDict()  # type: Any

    def get(self, key: Any, now: float) -> Any:
        with self._lock:
            found = self._items.get(key)
            if found is None:
                return None
            stored, value = found
            if now - stored >= self.seconds or now < stored:
                del self._items[key]
                return None
            return value

    def put(self, key: Any, value: Any, now: float) -> None:
        if self.seconds <= 0:
            return
        with self._lock:
            self._items[key] = (now, value)
            self._items.move_to_end(key)
            while len(self._items) > self.entries:
                self._items.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


class Runner(object):
    """Runs dashboards for one app."""

    def __init__(self, app: Any, workers: int = DEFAULT_WORKERS,
                 cache_seconds: float = CACHE_SECONDS, cache_entries: int = CACHE_ENTRIES):
        self.app = app
        self.workers = max(1, int(workers))
        self.cache = _Cache(cache_seconds, cache_entries)
        self.cache_seconds = cache_seconds

    # -- one query ----------------------------------------------------------------------

    def _query(self, request: Any, text: str, start: int, end: int, limit: int,
               refresh: bool) -> Tuple[Any, bool]:
        """(result, came from the cache).

        Every query runs through `app.query` as this caller, so the caller's data scope
        and field masks apply. A result is kept only under the caller's scope, so two
        viewers share one only when they may read exactly the same data.
        """
        scope = scope_key(request)
        key = (text, start, end, limit, scope)
        now = float(self.app.now())
        if not refresh and scope is not None:
            found = self.cache.get(key, now)
            if found is not None:
                return found, True
        result = self.app.query(request, text, start=start, end=end, limit=limit,
                                source="dashboard")
        if scope is not None:
            self.cache.put(key, result, now)
        return result, False

    def _range(self, value: Optional[Mapping[str, Any]], now: float,
               refresh: bool) -> Tuple[int, int, bool]:
        start, end, relative = resolve_range(value, now)
        if relative and not refresh and self.cache_seconds >= 1:
            anchor = now - now % self.cache_seconds
            start, end, relative = resolve_range(value, anchor)
        return start, end, relative

    # -- variables ----------------------------------------------------------------------

    def _options(self, request: Any, variable: Mapping[str, Any], values: Mapping[str, Any],
                 missing: Sequence[str], start: int, end: int,
                 refresh: bool) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
        """(the choices of a variable, what is to be said of them). The second is empty
        for a list that is whole. For choices that come from a query it holds `partial`
        and `notes` when the query was stopped by a limit, so values may be missing, and
        `truncated` with `total_options` when the query returned more values than
        `VARIABLE_OPTIONS`."""
        if variable["type"] == "list":
            return [dict(item) for item in variable.get("values") or []], {}
        if variable["type"] != "query":
            return [], {}
        blocked = [name for name in references(variable["query"]) if name in missing]
        if blocked:
            raise VariableError("$%s has no value, so the choices for $%s cannot be listed."
                                % (blocked[0], variable["name"]), variable=blocked[0])
        text, _ = substitute(variable["query"], values, list(values) + list(missing))
        result, _ = self._query(request, text, start, end, VARIABLE_OPTIONS, refresh)
        if getattr(result, "columns", None) is None:
            raise VariableError(
                "The query of $%s returns events. End it with a table whose first column "
                "holds the choices, for example `| stats count() by field | fields field`."
                % variable["name"], variable=variable["name"])
        seen = {}  # type: Dict[str, None]
        for row in result.rows or []:
            if not row or row[0] is None:
                continue
            value = row[0] if isinstance(row[0], str) else \
                "true" if row[0] is True else "false" if row[0] is False else str(row[0])
            seen.setdefault(value)          # every value is counted, in the query's order
        said = {}  # type: Dict[str, Any]
        meta = getattr(result, "meta", None) or {}
        if meta.get("partial") is True:
            said["partial"] = True
            said["notes"] = [str(note) for note in (meta.get("notes") or [])]
        if len(seen) > VARIABLE_OPTIONS:
            said["truncated"] = True
            said["total_options"] = len(seen)
        return [{"value": value, "label": value}
                for value in list(seen)[:VARIABLE_OPTIONS]], said

    def variables(self, request: Any, declared: Sequence[Mapping[str, Any]],
                  given: Optional[Mapping[str, Any]], start: int, end: int,
                  refresh: bool = False) -> Tuple[List[Dict[str, Any]], Dict[str, Any], List[str]]:
        """(what the page shows per variable, name -> value for substitution, names with
        no value). A variable later in the list may use an earlier one in its query."""
        given = given or {}
        names = [variable["name"] for variable in declared]
        unknown = sorted(set(given) - set(names))
        if unknown:
            raise ValidationError("This dashboard has no variable named %s" % unknown[0],
                                  field="variables.%s" % unknown[0])
        shown = []
        values = {}  # type: Dict[str, Any]
        missing = []  # type: List[str]
        for variable in declared:
            name = variable["name"]
            entry = {"name": name, "label": variable.get("label") or name,
                     "type": variable["type"], "multi": bool(variable.get("multi")),
                     "all": bool(variable.get("all")), "options": [], "value": None,
                     "error": None, "partial": False, "truncated": False,
                     "notes": []}  # type: Dict[str, Any]
            try:
                entry["options"], said = self._options(request, variable, values, missing,
                                                       start, end, refresh)
                # choices that are a part of the values say so on the variable itself
                entry.update(said)
            except Exception as err:  # noqa: BLE001 - the page still loads
                entry["error"] = describe_error(err, getattr(self.app, "log", None))
            if name in given and given[name] is not None:
                picked = clean_selection(variable, given[name], "variables.%s" % name)
            else:
                picked = variable.get("default")
            if picked in (None, "", []):
                if entry["options"] and variable["type"] != "text" and not variable.get("all"):
                    picked = entry["options"][0]["value"]
                elif variable.get("all"):
                    picked = {"all": True}
                else:
                    picked = None
            entry["value"] = picked
            if picked is None:
                missing.append(name)
            elif isinstance(picked, dict):
                values[name] = ALL
            else:
                values[name] = picked
            shown.append(entry)
        return shown, values, missing

    # -- panels -------------------------------------------------------------------------

    def _panel(self, request: Any, panel: Mapping[str, Any], values: Mapping[str, Any],
               missing: Sequence[str], base: Optional[Mapping[str, Any]], now: float,
               refresh: bool) -> Dict[str, Any]:
        began = time.monotonic()
        chart = panel.get("chart")
        out = {"id": panel.get("id"), "title": panel.get("title") or "", "chart": chart,
               "render": render_as(str(chart)), "query": panel.get("query"),
               "resolved_query": None, "status": "ok", "error": None, "data": None,
               "meta": None, "partial": False, "notes": [], "needs": None, "range": None,
               "cached": False, "ms": 0}  # type: Dict[str, Any]
        try:
            start, end, _ = self._range(panel.get("range") or base, now, refresh)
            out["range"] = {"start": _iso(start), "end": _iso(end),
                            "inherited": not panel.get("range")}
            blocked = [name for name in references(panel["query"]) if name in missing]
            if blocked:
                raise VariableError("$%s has no value. Pick one above." % blocked[0],
                                    variable=blocked[0])
            text, _ = substitute(panel["query"], values, list(values) + list(missing))
            out["resolved_query"] = text
            parsed = parse(text)
            result, cached = self._query(request, text, start, end, PANEL_ROWS, refresh)
            data = shape(out["render"], result, parsed, panel.get("options") or {},
                         start, end)
            meta = getattr(result, "meta", None) or {}
            if not events_counted(data):
                # A single number over events, and more match than were read: the
                # events read are not the number. The query is asked for its count. A
                # count that fails is the panel's error: no number is shown in its place.
                counted, again = self._query(request, text + " | count", start, end,
                                             PANEL_ROWS, refresh)
                number = _count_of(counted)
                if number is not None:
                    cached = cached and again
                    meta = getattr(counted, "meta", None) or {}
                    data = dict(data, value=number)
                    if meta.get("partial") is not True:
                        del data["at_least"]            # every matching event is counted
            out["cached"] = cached
            out["data"] = data
            # as the query reported it: nothing here rounds, renames or drops a value
            out["meta"] = {key: meta.get(key) for key in _META_KEYS}
            if "at_least" in meta:
                out["meta"]["at_least"] = meta["at_least"]  # beside a `matched` of None
            # a result that does not cover everything says so on the panel itself
            out["partial"] = meta.get("partial") is True
            out["notes"] = [str(note) for note in (meta.get("notes") or [])]
            # only an empty panel is explained: one with rows has its locations already
            if not getattr(result, "rows", None) and not getattr(result, "events", None):
                out["needs"] = needs_of(self.app, text)
        except Exception as err:  # noqa: BLE001 - one panel must not take the others down
            out["status"] = "error"
            out["error"] = describe_error(err, getattr(self.app, "log", None))
        out["ms"] = int((time.monotonic() - began) * 1000)
        return out

    def run(self, request: Any, body: Mapping[str, Any],
            variables: Optional[Mapping[str, Any]] = None,
            time_range: Optional[Mapping[str, Any]] = None,
            panel_ids: Optional[Sequence[str]] = None,
            refresh: bool = False) -> Dict[str, Any]:
        """Run the panels of a stored dashboard body for this caller.

        variables: name -> value chosen on the page (text, list, or {"all": true}).
        time_range: replaces the dashboard's own range for this run.
        panel_ids: run only these panels. refresh: skip the cache.
        """
        now = float(self.app.now())
        base = time_range if time_range is not None else body.get("range")
        start, end, relative = self._range(base, now, refresh)
        panels = list(body.get("panels") or [])
        if panel_ids is not None:
            known = set(panel.get("id") for panel in panels)
            unknown = [ident for ident in panel_ids if ident not in known]
            if unknown:
                raise ValidationError("This dashboard has no panel %s" % unknown[0],
                                      field="panels")
            panels = [panel for panel in panels if panel.get("id") in set(panel_ids)]
        shown, values, missing = self.variables(request, body.get("variables") or [],
                                                variables, start, end, refresh)

        def one(panel: Mapping[str, Any]) -> Dict[str, Any]:
            return self._panel(request, panel, values, missing, base, now, refresh)

        if len(panels) <= 1 or self.workers == 1:
            results = [one(panel) for panel in panels]
        else:
            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=min(self.workers, len(panels)),
                    thread_name_prefix="dashboard") as pool:
                results = list(pool.map(one, panels))
        return {
            "range": {"start": _iso(start), "end": _iso(end), "relative": relative},
            "generated_at": _iso(now),
            "variables": shown,
            "panels": results,
            "errors": sum(1 for item in results if item["status"] == "error"),
        }
