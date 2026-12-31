"""Run a parsed query against an engine. See docs/spec/query-language.md, sections 5 and 7.3.

    result = execute(query, engine, start, end, limit=100, max_scan=200_000)

Steps:

1. Resolve `let` bindings and subqueries, in order, and rewrite the AST: `InSet` becomes
   `InValues`, `Var` and `ToScalar` become `Lit`, a table in a `join` becomes a `TableVar`
   whose rows are in the lookups mapping under `"$" + name`.
2. Choose the indexes: the query's `_index` patterns matched against the engine's indexes,
   within `allowed_indexes` when it is given.
3. AND the `restrict` filter into the filter, compile it for the engine and for the matcher.
4. Run it one of three ways:
   - event query (no stages): page newest first, stop at `limit` accepted events;
   - pushdown (the first stage aggregates, the filter is exact, a plan exists): one
     aggregation request, later stages in memory on that table, cell for cell as the
     aggregation gave it (`_later_stages`: a `values()` list of one value stays a list);
   - scan (everything else): read matching events up to `max_scan`, run every stage in memory.

Access control: `restrict` and `allowed_indexes` apply to the main query and to every
subquery, at every depth. Nothing in a query can widen them. `mask` hides fields: it is
applied to the events as they were read, before a stage or a subquery can move a value
to a name the mask does not know (`_seen`).

`limit` caps the events returned, for any size of limit: pages are read until that many
events are found, the range is exhausted or `max_scan` hits were read. A table (the output
of `stats`, `fields`, ...) is returned whole; use `head` to shorten it. Every event
returned carries `_index`, the name of the index it came from; `_index` is virtual and no
filter sees it.

`meta` beyond the fields of `trailgrep.query.result.new_meta`:

- `more`: there are, or may be, further matching events beyond the ones returned (the
  limit was reached and hits were left unread), or the result is `partial`.
- `matched`: when the engine answers the filter exactly, every matching event in range,
  however many were returned or read. When rows are checked after the engine it is the
  number of matching events read, which is all of them unless `more` is true. None when
  that number is not all of them and `more` does not say so: a `head` had its rows and
  the read stopped there, with hits left that nobody checked. The result is whole, so
  `more` is false, and there is no count.
- `at_least`: only beside a `matched` of None: the matching events read by then.
- `engine_queries`: the requests made to the engine, searches and metadata alike.
- `indexes`: the indexes that were searched.

Times: every time in a result is spelled as the engine spells the `_time` of an event,
without trailing zeros in the fraction (`_engine_times`). In a filter, `=`, `!=` and
`in (...)` on `_time` or on a field that holds dates compare instants: the query's
timestamp is put in that spelling first (`enginefilter.same_instant`).

`explain` and `will_push_down` answer "how would this run" with the code that runs it.

Terms on group-by keys: in front of `stats ... by keys`, a term that the engine cannot
answer (a wildcard or a word on an index without tokens per field, a network, ...) and
that names only keys says the same of every event of a group. The engine aggregates
what it can answer exactly, narrowed by what it can tell of those terms, and the groups
whose keys fail them are dropped (`_on_groups`, `_keep_groups`): an exact table without
reading an event. Only for terms ANDed at the top of the filter, keys that hold text
alone, and no event with a list in a key (then the events are read as before).

A result that does not cover every matching event is never passed off as whole. Whenever
a read of the engine stops early (`max_scan`, a page the engine cut short, paging that
cannot go on) or a list of groups was cut at its size limit, `partial` is true, `exact`
is false, `more` is true and a note names the limit and how much was read. `exact` true
means: the result is exactly what the query asks for.

`count()` alone, `earliest()`, `latest()`, `min` and `max` of `_time` and the numeric
aggregates are answered by the engine whenever the filter is exact (see `pushdown`), so
that they cover every matching event however many there are.

`count(f)` is the number of events that hold a value in `f`, and the engine counts values
and aggregates numbers only. It is taken from the engine when two requests show that both
are the same inside the filter: no event holds the field without a number in it (an empty
string, text, an object below the path), and there are as many values as events with a
number (no lists). Otherwise the events are read. It is also read from the events when the
engine cannot say what kinds of value the field holds, or holds booleans or timestamps.

Paging: hits are read newest first with a sort on `_time` and `_shard_doc` as the
tie-breaker, and the next page starts after the sort pair of the last hit. An engine that
returns one sort value resumes after a timestamp, not after a document, so for such an
engine each full page is cut back to the last change of timestamp. The first page asks
for the true hit count; a read that ends with fewer hits than that is marked `partial`.

Field kinds: when the engine has `field_types`, it is asked once per query (and once per
subquery) which kinds of value the fields of the filter hold in the indexes and range
searched, and the filter is compiled for those. Value expansion: a term that is still not
exact on a field of text is replaced by the values that satisfy it, read with one `terms`
aggregation, when there are at most `MAX_EXPANDED_VALUES` of them and no event in range
holds a string of 255 bytes or more in the field. See `enginefilter`.

Grouping by `_index`: the engine has no field for the name of an index, and an event is
in exactly one index, so a group of `stats ... by _index` (or `timechart ... by _index`)
lies in one index. The stage is run without that key on each index in turn, as a query on
that index alone would be (the same restricted filter, the same plan, the same questions
to the engine), the name of the index is put into each row at the place of the key, and
the rows are ordered as a row scan orders its groups (`_run_by_index`). An index without a
matching event gives no row. This is done for up to `MAX_INDEX_AGGREGATIONS` indexes, and
only when every one of them can be aggregated by the engine; otherwise the events are
read as before. `top` and `rare` on `_index` read the events.

Values of 255 bytes or more are in no value column. A filter that had to let such events
through (`EngineFilter.long_fields`) is compiled again without them when no event in range
holds one, and a group-by that would leave them out is aggregated in memory, or marked
approximate with a note when there are more events than `max_scan`.
"""

import dataclasses
import fnmatch
import json
import re
import sys
import time
import types
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .. import searchguard
from ..core.flatten import LONG_FIELD, leaf_to_str
from ..core.timeutil import TimeError, epoch_seconds, parse_duration, parse_rfc3339
from ..engine import (DEFAULT_PROFILE, INDEX_PREFIX, PROFILES, EngineError, one_view,
                      weakest_caps)
from . import ast
from .enginefilter import compile_engine_filter, same_instant
from .errors import QueryError
from .expr import compile_expr
from .predicate import compile_predicate
from .pushdown import plan_pushdown
from .result import Result
from .stages import MAX_VALUES, run_stages, sort_key
# The stage handlers themselves, to carry on from a table: see `_later_stages`.
from .stages import _HANDLERS as _STAGE_HANDLERS
from .stages import _Context as _StageContext

__all__ = ["execute", "explain", "will_push_down", "resolve_time_bound", "CHEAP_CANDIDATES_MAX",
           "MAX_INDEX_AGGREGATIONS", "MAX_SUBQUERIES",
           "MAX_SUBQUERY_DEPTH",
           "MAX_SUBQUERY_ROWS", "MAX_SET_VALUES", "MAX_EXPANDED_VALUES", "MAX_EXPANSIONS"]

MAX_SUBQUERIES = 16
MAX_SUBQUERY_DEPTH = 3
MAX_SUBQUERY_ROWS = 100000
MAX_SET_VALUES = 10000
#: Value expansion: the most distinct values of a field one term may be tried against,
#: and the most lists of values one query (or subquery) may ask the engine for.
MAX_EXPANDED_VALUES = 1000
MAX_EXPANSIONS = 8
#: A glob such as `host=*0007.example.com` can leave its piece behind a leading `*` out
#: when the cheaper pieces alone bring at most this many candidates. Measured on Quickwit
#: 0.9.3 with 13.8 million events: searching for such a piece costs 2 to 3 seconds on a
#: cold index (0.1 to 1.8 warm), candidates are read and checked at about 2,400 rows a
#: second, and counting them takes 10 to 30 ms. So up to about 2,000 candidates it is
#: quicker to check them than to search for the piece; above that the piece is searched,
#: which also keeps the candidates under the scan limit.
CHEAP_CANDIDATES_MAX = 2000
#: The virtual field that names the index of a returned event.
INDEX_FIELD = "_index"
#: In the `meta` of a result on its way out of `_run_resolved`: `matched` is the matching
#: events a read had found when it stopped, not all of them. `execute` takes it out
#: again (`_uncounted`); no caller sees it.
_STOPPED_COUNT = "count_stopped"
#: `stats ... by _index` is answered with one aggregation per index for up to this many
#: indexes. Each index costs two to four small requests, one after the other (the kinds of
#: its fields, the checks of the plan, the aggregation), so 64 indexes are some 200
#: requests. With more indexes than this the events are read, as they were before.
MAX_INDEX_AGGREGATIONS = 64
#: The kinds of value whose storage in the engine is known here.
_KNOWN_KINDS = frozenset(("text", "int", "float", "bool", "date"))
_NUMBER_KINDS = frozenset(("int", "float"))
_TEXT_KINDS = frozenset(("text",))
#: A time as `run_stages` prints it (`earliest()`, `latest()`, a `timechart` bucket,
#: `time_bucket`): always three fraction digits.
_ROW_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z\Z")
#: What an index name or a pattern for one is made of. Anything else is a caller's
#: stand-in for "nothing", not something the user wrote.
_INDEX_PATTERN = re.compile(r"[A-Za-z0-9*?][A-Za-z0-9*?._-]*\Z")
#: Fields that are not dynamic fields: `field_types` is not asked about them.
_RESERVED_FIELDS = frozenset(("_time", "_type", "_id", "_file", "_ingest_time", "_all", "_index",
                              LONG_FIELD))
#: Page sizes for reading hits. The engine returns at most 10,000 hits per request.
MIN_PAGE = 1000
MAX_PAGE = 10000

#: Newest first. `_shard_doc` breaks ties, so `search_after` with the sort pair of the last
#: hit returns exactly the next hits, also when many events share a timestamp.
_SORT = [{"_time": {"order": "desc"}}, {"_shard_doc": {"order": "desc"}}]

# --------------------------------------------------------------------------- time bounds


def resolve_time_bound(text: Any, start: Optional[int], end: Optional[int]) -> int:
    """Epoch seconds for a subquery bound: `@start` or `@end` (the main range), either with
    a signed duration (`@start-30d`), a bare signed duration relative to the main end
    (`-7d`), or an RFC 3339 time."""
    if not isinstance(text, str) or not text.strip():
        raise QueryError("a time bound must be @start, @end, a duration like -7d or an "
                         "RFC 3339 time, not %r" % (text,))
    value = text.strip()
    anchor = end
    name = "@end"
    rest = value
    if value.startswith("@start"):
        anchor, name, rest = start, "@start", value[len("@start"):]
    elif value.startswith("@end"):
        rest = value[len("@end"):]
    elif value[0] not in "+-":
        try:
            return epoch_seconds(parse_rfc3339(value))
        except (TimeError, ValueError, OverflowError):
            raise QueryError("not a time bound: %r (use @start, @end, a duration like -7d or "
                             "an RFC 3339 time)" % (text,))
    if anchor is None:
        raise QueryError("%r needs the query to have %s time" % (
            text, "a start" if name == "@start" else "an end"))
    rest = rest.strip()
    if not rest:
        return int(anchor)
    if rest[0] not in "+-":
        raise QueryError("not a time bound: %r (write a signed duration after %s, as in %s-1h)"
                         % (text, name, name))
    try:
        seconds = parse_duration(rest[1:])
    except (TimeError, ValueError):
        raise QueryError("not a duration in the time bound %r (use forms like 30s, 5m, 1h, 7d)"
                         % (text,))
    moved = anchor - seconds if rest[0] == "-" else anchor + seconds
    return int(moved // 1)


# --------------------------------------------------------------------------- tables


class _Table(object):
    """A table bound by `let` or produced inline: a subquery result or a lookup table.

    `source` is what goes into the lookups mapping for `join`: the list of rows, or the
    caller's own table object (which may have a fast `lookup`). `column` is the column a
    set is read from, when one was named.
    """

    def __init__(self, source: Any, name: str, column: Optional[str] = None,
                 columns: Optional[List[str]] = None) -> None:
        self.source = source
        self.name = name
        self.column = column
        self.columns = columns

    def rows(self) -> Iterable[Dict[str, Any]]:
        method = getattr(self.source, "rows", None)
        rows = method() if callable(method) else self.source
        if rows is None or isinstance(rows, (str, bytes, dict)):
            raise QueryError("lookup table %r is not a list of rows" % (self.name,))
        return rows

    def first_column(self, rows: List[Dict[str, Any]]) -> Optional[str]:
        if self.column is not None:
            return self.column
        if self.columns:
            return self.columns[0]
        for row in rows:
            for key in row:
                return key
        return None


def _cell_values(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        out: List[Any] = []
        for item in value:
            out.extend(_cell_values(item))
        return out
    if isinstance(value, dict):
        return []
    return [value]


class _Context(object):
    """What is shared by a query and all of its subqueries."""

    def __init__(self, engine: Any, start: Optional[int], end: Optional[int], max_scan: int,
                 lookups: Optional[Dict[str, Any]], now: Any, restrict: Any,
                 allowed_indexes: Optional[Iterable[str]],
                 asked_indexes: Optional[Iterable[str]] = None, plan_only: bool = False,
                 mask: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None) -> None:
        self.engine = engine
        #: An event as the caller may see it (`execute`'s `mask`), or None: see `_seen`.
        self.mask = mask
        #: The index patterns as the user wrote them, when the caller resolved them itself.
        self.asked = None if asked_indexes is None else tuple(asked_indexes)
        #: Decide how the main query would run and stop there (`explain`).
        self.plan_only = plan_only
        self.start = start
        self.end = end
        self.max_scan = max(int(max_scan), 0)
        self.lookups: Dict[str, Any] = dict(lookups or {})
        self.now = now
        self.restrict = None if isinstance(restrict, ast.MatchAll) else restrict
        self.allowed = None if allowed_indexes is None else list(allowed_indexes)
        self.subqueries = 0
        self.generated = 0
        self.engine_ms = 0.0
        self.engine_queries = 0
        self.unacknowledged = False
        #: Where the events of the main query go on from (`execute`'s `after`), or None.
        self.after: Any = None
        self._available: Optional[List[str]] = None
        self._caps: Dict[str, Any] = {}

    def caps(self, indexes: List[str]) -> Any:
        """What every one of these indexes can answer (their index profiles). None, which
        means `full`, for an engine without profiles."""
        reader = getattr(self.engine, "index_caps", None)
        if reader is None or not indexes:
            return None
        for name in indexes:
            if name not in self._caps:
                self._caps[name] = reader(name)
        return weakest_caps(self._caps[name] for name in indexes)

    def search(self, indexes: List[str], body: Dict[str, Any], start: Optional[int],
               end: Optional[int]) -> Dict[str, Any]:
        # Between two reads of the engine a search that was cancelled, or that is past
        # its deadline, stops, whatever the engine: not every engine asks for itself.
        searchguard.check()
        began = time.monotonic()
        self.engine_queries += 1
        try:
            response = self.engine.search(indexes, body, start, end)
            if response.get("unacknowledged") is True:
                self.unacknowledged = True
            return response
        finally:
            self.engine_ms += (time.monotonic() - began) * 1000.0

    def field_kinds(self, indexes: List[str], fields: Iterable[str], start: Optional[int],
                    end: Optional[int]) -> Optional[Dict[str, Any]]:
        """`{field: kinds}` for these fields over the indexes and range, or None when the
        engine cannot say (then every kind is possible)."""
        reader = getattr(self.engine, "field_types", None)
        if reader is None or not indexes:
            return None
        wanted = sorted(set(fields))
        if not wanted:
            return {}
        began = time.monotonic()
        self.engine_queries += 1
        try:
            found = reader(indexes, wanted, start, end)
        except EngineError as err:
            if err.status is None:
                raise  # the engine is unreachable; the search would fail too
            return None
        finally:
            self.engine_ms += (time.monotonic() - began) * 1000.0
        return found if isinstance(found, dict) else None

    def _readable(self, name: str) -> bool:
        if self.allowed is None:
            return True
        return any(name == entry or ("*" in entry and fnmatch.fnmatchcase(name, entry))
                   for entry in self.allowed)

    def indexes(self, patterns: Iterable[str]) -> List[str]:
        """The indexes a query (or subquery) reads. Asking by name for an index that does
        not exist or that the caller may not read is an error; a pattern selects among the
        readable ones."""
        patterns = list(patterns or ())
        if self._available is None:
            # A chunk bucket can pin a named index directly in this query's view.
            # Check permissions before probing storage, even for a missing name.
            direct = getattr(self.engine, "explicit_index_exists", None)
            if (callable(direct) and len(patterns) == 1 and isinstance(patterns[0], str)
                    and patterns[0] and "*" not in patterns[0]):
                name = patterns[0]
                if not self._readable(name):
                    raise QueryError("you may not read the index %r" % (name,))
                if not direct(name):
                    raise QueryError("unknown index %r" % (name,))
                return [name]
            self._available = sorted(self.engine.list_indexes())
        readable = [name for name in self._available if self._readable(name)]
        if not patterns:
            return readable
        chosen: List[str] = []
        for pattern in patterns:
            if not isinstance(pattern, str) or not pattern:
                raise QueryError("an index name must be text, not %r" % (pattern,))
            if "*" in pattern:
                found = [name for name in readable if fnmatch.fnmatchcase(name, pattern)]
            elif pattern in readable:
                found = [pattern]
            elif self.allowed is not None and not self._readable(pattern):
                raise QueryError("you may not read the index %r" % (pattern,))
            else:
                raise QueryError("unknown index %r" % (pattern,))
            for name in found:
                if name not in chosen:
                    chosen.append(name)
        return chosen


# --------------------------------------------------------------------------- resolving


class _Resolver(object):
    """Rewrites one query's AST into its resolved form, running subqueries as it goes."""

    def __init__(self, context: _Context, scope: Dict[str, Tuple[str, Any]], depth: int) -> None:
        self.context = context
        self.scope = scope
        self.depth = depth

    # -- bindings ----------------------------------------------------------------

    def bind(self, let: ast.Let, own: set) -> None:
        if not isinstance(let, ast.Let) or not isinstance(let.name, str):
            raise QueryError("not a let binding: %r" % (let,))
        if let.name in own:
            raise QueryError("$%s is bound twice; a name is bound once" % let.name)
        own.add(let.name)
        if ast.is_table_ref(let.value):
            self.scope[let.name] = ("table", self.table(let.value))
            return
        # The value stays for as long as the query runs, and a query may bind as many as
        # it likes: `kept` has a long text that the expression made charged to the
        # memory budget of the search.
        value = compile_expr(self.rewrite(let.value), kept=True)({}, self.context.now)
        if isinstance(value, (list, tuple)):
            leaves = _cell_values(value)
            value = leaves[0] if leaves else None
        if value is not None and not isinstance(value, (bool, int, float, str)):
            raise QueryError("let %s must be a single value or a table" % let.name)
        self.scope[let.name] = ("scalar", value)

    def table(self, reference: Any) -> _Table:
        if isinstance(reference, ast.TableVar):
            binding = self.scope.get(reference.name)
            if binding is None:
                raise QueryError("unknown table $%s; bind it with let first" % reference.name)
            if binding[0] != "table":
                raise QueryError("$%s is a value, not a table" % reference.name)
            return binding[1]
        if isinstance(reference, ast.LookupTable):
            if reference.name not in self.context.lookups:
                raise QueryError("unknown lookup table %r" % (reference.name,))
            return _Table(self.context.lookups[reference.name], reference.name, reference.column)
        if isinstance(reference, ast.Subquery):
            return self.subquery(reference)
        raise QueryError("not a table: %r" % (reference,))

    def subquery(self, reference: ast.Subquery) -> _Table:
        context = self.context
        context.subqueries += 1
        if context.subqueries > MAX_SUBQUERIES:
            raise QueryError("a query may hold at most %d subqueries" % MAX_SUBQUERIES)
        if self.depth + 1 > MAX_SUBQUERY_DEPTH:
            raise QueryError("subqueries may be nested at most %d deep" % MAX_SUBQUERY_DEPTH)
        if not isinstance(reference.query, ast.Query):
            raise QueryError("a subquery needs a query, not %r" % (reference.query,))
        start, end = context.start, context.end
        if reference.earliest is not None:
            start = resolve_time_bound(reference.earliest, context.start, context.end)
        if reference.latest is not None:
            end = resolve_time_bound(reference.latest, context.start, context.end)
        if start is not None and end is not None and start > end:
            raise QueryError("a subquery's earliest time is after its latest time")
        result = _run_query(context, reference.query, start, end, MAX_SUBQUERY_ROWS + 1,
                            self.depth + 1, self.scope, True)
        if result.meta.get("partial"):
            raise QueryError("a subquery had to read more than %d events; narrow its filter or "
                             "its time range" % context.max_scan)
        if result.columns is not None:
            columns = list(result.columns)
            rows = [dict(zip(columns, row)) for row in (result.rows or [])]
        else:
            rows = list(result.events or [])
            columns = list(rows[0]) if rows else []
        if len(rows) > MAX_SUBQUERY_ROWS:
            raise QueryError("a subquery returned more than %d rows" % MAX_SUBQUERY_ROWS)
        context.generated += 1
        return _Table(rows, "subquery %d" % context.generated, None, columns)

    def set_values(self, reference: Any) -> Tuple[str, ...]:
        table = self.table(reference)
        rows = table.rows()
        if not isinstance(rows, list):
            rows = list(rows)
        column = table.first_column(rows)
        values: Dict[str, None] = {}
        found = False
        for row in rows:
            if not isinstance(row, dict):
                raise QueryError("lookup table %r has a row that is not an object" % (table.name,))
            if column in row:
                found = True
            for leaf in _cell_values(row.get(column)):
                values[leaf if isinstance(leaf, str) else leaf_to_str(leaf)] = None
                if len(values) > MAX_SET_VALUES:
                    raise QueryError("a set may hold at most %d values; %s has more"
                                     % (MAX_SET_VALUES, table.name))
        if rows and table.column is not None and not found:
            raise QueryError("%s has no column %r" % (table.name, table.column))
        return tuple(values)

    def scalar(self, reference: Any, column: Optional[str]) -> Any:
        table = self.table(reference)
        for row in table.rows():
            if not isinstance(row, dict):
                raise QueryError("lookup table %r has a row that is not an object" % (table.name,))
            name = column if column is not None else table.first_column([row])
            leaves = _cell_values(row.get(name))
            return leaves[0] if leaves else None
        return None

    def join_table(self, reference: Any) -> Any:
        """A table reference for `join` that `run_stages` can read from the lookups."""
        if isinstance(reference, ast.LookupTable):
            if reference.name not in self.context.lookups:
                raise QueryError("unknown lookup table %r" % (reference.name,))
            return reference
        table = self.table(reference)
        if isinstance(reference, ast.TableVar):
            name = reference.name
        else:
            name = "_subquery%d" % self.context.generated
        self.context.lookups["$" + name] = table.source
        return ast.TableVar(name)

    # -- the rewrite -------------------------------------------------------------

    def rewrite(self, node: Any) -> Any:
        if isinstance(node, ast.InSet):
            return ast.InValues(node.field, self.set_values(node.table))
        if isinstance(node, ast.Var):
            binding = self.scope.get(node.name)
            if binding is None:
                raise QueryError("unknown variable $%s; bind it with let first" % node.name)
            if binding[0] != "scalar":
                raise QueryError("$%s is a table; use it with `in`, `join` or toscalar()"
                                 % node.name)
            return ast.Lit(binding[1])
        if isinstance(node, ast.ToScalar):
            return ast.Lit(self.scalar(node.table, node.column))
        if isinstance(node, ast.Join):
            return dataclasses.replace(node, table=self.join_table(node.table))
        if isinstance(node, ast.Subquery):
            raise QueryError("a subquery cannot be used here; use it with `in`, `join`, "
                             "toscalar() or let")
        if isinstance(node, tuple):
            changed = tuple(self.rewrite(item) for item in node)
            return changed if any(a is not b for a, b in zip(changed, node)) else node
        if dataclasses.is_dataclass(node) and not isinstance(node, type):
            updates = {}
            for spec in dataclasses.fields(node):
                old = getattr(node, spec.name)
                new = self.rewrite(old)
                if new is not old:
                    updates[spec.name] = new
            return dataclasses.replace(node, **updates) if updates else node
        return node


# --------------------------------------------------------------------------- reading hits


def _reported_total(response: Dict[str, Any]) -> Optional[int]:
    """Count for the snapshot searched, or None if only a lower bound is known.

    A missing chunk receipt makes the overall query partial. We can still run
    aggregation checks on the visible snapshot without pulling all its events
    into the planner. The context carries the warning through to the result.
    """
    total = (response.get("hits") or {}).get("total")
    if isinstance(total, dict):
        if total.get("relation") == "gte" and response.get("unacknowledged") is True:
            total = response.get("visible_total")
        elif total.get("relation") not in (None, "eq"):
            return None
        else:
            total = total.get("value")
    if isinstance(total, bool) or not isinstance(total, int):
        return None
    return total


def _with_index(source: Dict[str, Any], hit: Dict[str, Any], indexes: List[str]) -> Dict[str, Any]:
    """The event of a hit with `_index`, the public name of the index it came from."""
    name = hit.get("_index")
    if isinstance(name, str) and name:
        if name.startswith(INDEX_PREFIX):
            name = name[len(INDEX_PREFIX):]
    elif len(indexes) == 1:
        name = indexes[0]
    else:
        return source
    source[INDEX_FIELD] = name
    return source


def _hit_key(hit: Dict[str, Any]) -> str:
    source = hit.get("_source") or {}
    key = source.get("_id")
    return key if isinstance(key, str) else repr(sorted(source.items(), key=lambda item: item[0]))


def _page_size(want: Optional[int], have: int, verifying: bool) -> int:
    if want is None:
        return MAX_PAGE
    # One extra hit suffices to detect more results. Only the row verifier
    # can discard candidates, so only it needs a minimum page of spare rows.
    if not verifying:
        return min(want - have + 1, MAX_PAGE)
    return min(max((want - have) * 10 + 1, MIN_PAGE), MAX_PAGE)


class _Scan(object):
    """The outcome of reading hits: accepted events and how the reading went."""

    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []
        self.scanned = 0
        self.partial = False
        #: The read stopped because `want` events were found.
        self.limited = False
        #: The engine's count of hits for the query; None when it did not give a true one.
        self.total: Optional[int] = None
        self.notes: List[str] = []
        #: The read stopped at `max_scan` hits.
        self.capped = False
        #: The sort values of the last hit read, when the read stopped before the end of
        #: the hits and the engine gave a tie-breaker; else None. See `Result.cursor`.
        self.cursor: Any = None

    @property
    def unread(self) -> bool:
        """Are there, or may there be, hits of the engine that were not read?"""
        return self.partial or (self.limited and (self.total is None or self.scanned < self.total))


def _count(number: int) -> str:
    return "{:,}".format(number)


def _capped_note(scan: _Scan, max_scan: int, exact: bool) -> str:
    """What to tell the user when a read stopped at `max_scan` hits."""
    read = "Read the newest %s" % _count(scan.scanned)
    if scan.total is None:
        read += " matching events and stopped at the scan limit of %s" % _count(max_scan)
    elif exact:
        read += " of %s matching events (the scan limit is %s)" % (_count(scan.total), _count(max_scan))
    else:
        read += " of the %s events the engine found for this filter, which is checked row " \
                "by row (the scan limit is %s)" % (_count(scan.total), _count(max_scan))
    return read + "; the result covers those only. Narrow the time range or the filter."


def _cursor(sort: Any) -> Any:
    """The sort values of a hit as a cursor: only with a tie-breaker, without which the
    engine would skip the rest of a timestamp on resume."""
    return list(sort) if isinstance(sort, (list, tuple)) and len(sort) >= 2 else None


def _read_events(context: _Context, indexes: List[str], es_query: Dict[str, Any],
                 start: Optional[int], end: Optional[int],
                 verify: Optional[Callable[[Dict[str, Any]], bool]], want: Optional[int],
                 start_after: Any = None) -> _Scan:
    """Page through the hits of a query, newest first. Stops at `want` accepted events
    (None for all), which sets `limited`, or after `max_scan` hits, which sets `partial`
    unless they were every hit the engine counted.
    With `start_after`, the `cursor` of an earlier read of the same query, the read goes
    on after that hit; the engine's count of all hits is then not asked for."""
    scan = _Scan()
    if not indexes:
        return scan
    if want is not None and want <= 0:
        # Nothing to return; the count still tells whether anything matches.
        scan.limited = True
        scan.total = _reported_total(context.search(
            indexes, {"query": es_query, "size": 0, "track_total_hits": True}, start, end))
        return scan
    after: Any = start_after
    resume_keys: set = set()
    size = _page_size(want, 0, verify is not None)
    while True:
        budget = context.max_scan - scan.scanned
        if budget <= 0:
            if scan.total is not None and scan.scanned >= scan.total:
                # The limit was reached with the last hit the engine counted: every hit was
                # read, and the read is as whole as one the limit played no part in.
                return scan
            scan.partial = True
            scan.capped = True
            scan.cursor = _cursor(after)  # every hit up to this one was read
            scan.notes.append(_capped_note(scan, context.max_scan, verify is None))
            return scan
        asked = min(size, budget)
        body: Dict[str, Any] = {"query": es_query, "size": asked, "sort": _SORT}
        first = after is None and scan.scanned == 0
        if first:
            body["track_total_hits"] = True  # without it the engine's count is a lower bound
        else:
            body["search_after"] = after
        response = context.search(indexes, body, start, end)
        hits = (response.get("hits") or {}).get("hits") or []
        if first:
            scan.total = _reported_total(response)
        full = len(hits) >= asked
        keep = len(hits)
        resume: Any = None
        stuck = False
        if full:
            last = hits[-1].get("sort")
            if last is None:
                stuck = True
                scan.notes.append("the engine returned no sort values, so only one page was read")
            elif isinstance(last, list) and len(last) >= 2:
                resume = last  # a tie-breaker came back: the next page starts after this hit
            else:
                # An engine without a tie-breaker skips the rest of a timestamp on resume.
                # Cut the page back to the last change of timestamp; the tail comes again.
                while keep > 0 and hits[keep - 1].get("sort") == last:
                    keep -= 1
                if keep == 0:
                    if asked < min(MAX_PAGE, budget):
                        size = min(MAX_PAGE, asked * 10)
                        continue  # ask again for a page that can hold the whole group
                    keep = len(hits)
                    resume = last
                    scan.partial = True
                    scan.notes.append("more than %s events share one timestamp and the engine "
                                      "gives no way to page through them; some of them are "
                                      "missing" % _count(keep))
                else:
                    resume = hits[keep - 1].get("sort")
        fresh = 0
        tail: List[Dict[str, Any]] = []
        for position, hit in enumerate(hits):
            if after is not None and hit.get("sort") == after and _hit_key(hit) in resume_keys:
                continue  # an engine that resumes at the sort value, not after it
            source = hit.get("_source") or {}
            accepted = verify is None or verify(source)
            if position >= keep:
                # Past the cut: only useful when it completes the result right now.
                if want is None:
                    break
                if accepted:
                    tail.append(_with_index(source, hit, indexes))
                    if len(scan.events) + len(tail) >= want:
                        scan.events.extend(tail)
                        scan.scanned += position - keep + 1
                        scan.limited = True
                        return scan
                continue
            scan.scanned += 1
            fresh += 1
            if accepted:
                scan.events.append(_with_index(source, hit, indexes))
                if want is not None and len(scan.events) >= want:
                    scan.limited = True
                    scan.cursor = _cursor(hit.get("sort"))  # the read stopped at this hit
                    return scan
        if not full:
            if scan.total is not None and scan.scanned < scan.total:
                # The engine counted more hits than it handed out. Never pass that over.
                scan.partial = True
                scan.notes.append("the engine returned %s of the %s events it counted; the "
                                  "result covers those only" % (_count(scan.scanned), _count(scan.total)))
            return scan
        if stuck or fresh == 0:
            scan.partial = True
            if not stuck:
                scan.notes.append("paging made no progress after %s events; the result covers "
                                  "those only" % _count(scan.scanned))
            return scan
        resume_keys = set(_hit_key(hit) for hit in hits[:keep] if hit.get("sort") == resume)
        after = resume
        size = _page_size(want, len(scan.events), verify is not None)


# --------------------------------------------------------------------------- kinds and values


def _filter_fields(node: Any, found: Optional[set] = None) -> set:
    """The plain dynamic fields a filter names."""
    found = set() if found is None else found
    if isinstance(node, (ast.And, ast.Or)):
        for child in node.children:
            _filter_fields(child, found)
    elif isinstance(node, ast.Not):
        _filter_fields(node.child, found)
    elif isinstance(node, (ast.Term, ast.Exists, ast.InValues)):
        name = node.field
        if isinstance(name, str) and name and "*" not in name and name not in _RESERVED_FIELDS:
            found.add(name)
    return found


def _stage_fields(stage: Any) -> set:
    """The plain dynamic fields the first stage groups by or aggregates, for pushdown."""
    names: List[Any] = []
    if isinstance(stage, ast.Stats):
        names = list(stage.by or ()) + [agg.field for agg in stage.aggs or ()]
    elif isinstance(stage, ast.Timechart):
        names = [stage.by] + [agg.field for agg in stage.aggs or ()]
    elif isinstance(stage, ast.Top):
        names = list(stage.fields or ())
    return set(name for name in names
               if isinstance(name, str) and name and "*" not in name and name not in _RESERVED_FIELDS)


class _Values(object):
    """`values(field, narrowing)` for `compile_engine_filter`: the distinct strings of a
    field among the events of the range that match an engine query, from one `terms`
    aggregation. None when they cannot be listed."""

    def __init__(self, context: _Context, indexes: List[str], start: Optional[int],
                 end: Optional[int]) -> None:
        self.context = context
        self.indexes = indexes
        self.start = start
        self.end = end
        self.asked = 0
        self._lists: Dict[Tuple[str, str], Optional[List[str]]] = {}
        self._long: Dict[str, bool] = {}

    def no_long_values(self, field: str) -> bool:
        """True when no event in range holds a string of 255 bytes or more in `field`;
        such a string is in no value column, so no list of values would show it."""
        if field not in self._long:
            body = {"query": {"term": {LONG_FIELD: field}}, "size": 0, "track_total_hits": True}
            self._long[field] = _reported_total(
                self.context.search(self.indexes, body, self.start, self.end)) == 0
        return self._long[field]

    def __call__(self, field: str, narrowing: Optional[Dict[str, Any]]) -> Optional[List[str]]:
        key = (field, json.dumps(narrowing, sort_keys=True))
        if key not in self._lists:
            try:
                self._lists[key] = self._ask(field, narrowing)
            except EngineError as err:
                if err.status is None:
                    raise  # the engine is unreachable; the search would fail too
                self._lists[key] = None
        return self._lists[key]

    def _ask(self, field: str, narrowing: Optional[Dict[str, Any]]) -> Optional[List[str]]:
        if self.asked >= MAX_EXPANSIONS or not self.no_long_values(field):
            return None
        self.asked += 1
        body = {"query": narrowing if narrowing is not None else {"match_all": {}}, "size": 0,
                "aggs": {"values": {"terms": {"field": field, "size": MAX_EXPANDED_VALUES + 1}}}}
        response = self.context.search(self.indexes, body, self.start, self.end)
        terms = (response.get("aggregations") or {}).get("values")
        if not isinstance(terms, dict):
            return None
        buckets = terms.get("buckets") or []
        if len(buckets) > MAX_EXPANDED_VALUES or terms.get("sum_other_doc_count"):
            return None
        values: List[str] = []
        for bucket in buckets:
            value = bucket.get("key")
            if not isinstance(value, str) or "key_as_string" in bucket:
                return None  # a number or a boolean: the field holds more than text
            values.append(value)
        return values


# --------------------------------------------------------------------------- running


def _holds_a_number(name: str) -> Dict[str, Any]:
    """Events with a number in the field. Whole bounds: they are read alike on a column of
    whole numbers and on one of floats."""
    return {"bool": {"should": [{"range": {name: {"gte": 0}}}, {"range": {name: {"lt": 0}}}],
                     "minimum_should_match": 1}}


def _pushdown_checks(context: _Context, plan: Any, es_query: Dict[str, Any], indexes: List[str],
                     start: Optional[int], end: Optional[int],
                     notes: List[str]) -> Tuple[bool, Optional[int]]:
    """Ask the engine whether its aggregation would be what `run_stages` gives.
    `(yes, long_count)`: `long_count` is the number of events with a value of 255 bytes
    or more in a group-by field (None when the engine does not say). May raise EngineError."""
    long_count: Optional[int] = 0
    if plan.long_fields:
        asked = {"bool": {"filter": [es_query, {"terms": {LONG_FIELD: list(plan.long_fields)}}]}}
        long_count = _reported_total(context.search(
            indexes, {"query": asked, "size": 0, "track_total_hits": True}, start, end))
    # `count(f)`: an event that holds the field and no number in it (an empty string, a
    # boolean, an object below the path) is counted by `run_stages`, not by the engine.
    guards = list(plan.guards) + [
        {"bool": {"filter": [{"exists": {"field": name}}], "must_not": [_holds_a_number(name)]}}
        for name in plan.counted_fields]
    if guards:
        guard = {"bool": {"filter": [es_query, {"bool": {"should": guards,
                                                        "minimum_should_match": 1}}]}}
        found = context.search(indexes, {"query": guard, "size": 0, "track_total_hits": True},
                               start, end)
        if _reported_total(found) != 0:
            what = "values that are not numbers" if plan.counted_fields else "text values"
            notes.append("an aggregated field holds %s; aggregated in memory" % what)
            return False, long_count
    for name in plan.counted_fields:
        # The engine counts values. As many values as events that hold one: no lists.
        holding = {"bool": {"filter": [es_query, _holds_a_number(name)]}}
        found = context.search(indexes, {"query": holding, "size": 0, "track_total_hits": True,
                                         "aggs": {"v": {"stats": {"field": name}}}}, start, end)
        values = ((found.get("aggregations") or {}).get("v") or {}).get("count")
        if values is None or int(values) != _reported_total(found):
            notes.append("%s holds lists of values, which the engine counts one by one; "
                         "aggregated in memory" % name)
            return False, long_count
    return True, long_count


def _pushdown(context: _Context, plan: Any, es_query: Dict[str, Any], indexes: List[str],
              start: Optional[int], end: Optional[int], complete: bool, notes: List[str],
              cut: List[bool]) -> Optional[Tuple[List[str], List[List[Any]], bool, int]]:
    """`(columns, rows, approximate, matched)` from engine aggregations, or None when the
    result would not be what `run_stages` gives and the caller must scan. `cut[0]` is set
    when groups are missing from the rows (a list of groups hit its size limit and there
    are too many events to aggregate in memory)."""
    try:
        allowed, long_count = _pushdown_checks(context, plan, es_query, indexes, start, end, notes)
        if not allowed:
            return None
        unlisted: Optional[int] = 0
        listed = [name for name in plan.values_fields if name != "_type"]
        if listed:
            # A value of 255 bytes or more is in no value column, so in no `values()` list.
            asked = {"bool": {"filter": [es_query, {"terms": {LONG_FIELD: listed}}]}}
            unlisted = _reported_total(context.search(
                indexes, {"query": asked, "size": 0, "track_total_hits": True}, start, end))
        body: Dict[str, Any] = {"query": es_query, "size": 0, "track_total_hits": True}
        if plan.aggs:
            body["aggs"] = plan.aggs
        response = context.search(indexes, body, start, end)
        columns, rows, approximate, cut_off = plan.read_detail(response)
    except EngineError as err:
        if err.status is None:
            raise  # the engine is unreachable; a scan would fail too
        notes.append("the engine could not aggregate (%s); aggregated in memory" % (err,))
        return None
    if cut_off and (complete or plan.must_be_complete):
        notes.append("the engine cut off a list of groups; aggregated in memory")
        return None
    matched = _reported_total(response) or 0
    if unlisted != 0:
        approximate = True
        notes.append("%s events hold a value of 255 bytes or more in %s; the engine lists no "
                     "value of that length, so the values() lists do not show it."
                     % ("some" if unlisted is None else _count(unlisted), ", ".join(listed)))
    if plan.values_cut:
        notes.append("A group holds more than %d distinct values in a values() list: the list "
                     "shows %d of the most frequent ones, not the smallest as a row scan does."
                     % (MAX_VALUES, MAX_VALUES))
    if cut_off and plan.group_limit is not None:
        # Groups are missing from the table, not just estimated.
        if matched <= context.max_scan:
            notes.append("more than %s groups; aggregated in memory" % _count(plan.group_limit))
            return None
        notes.append("A list of groups was cut at %s, the largest by count; the other groups "
                     "are missing. Narrow the time range or the filter." % _count(plan.group_limit))
        cut[0] = True
    if long_count != 0:
        # The engine has no group for a value of 255 bytes or more.
        how_many = "%d" % long_count if long_count is not None else "some"
        where = ", ".join(plan.long_fields)
        if matched <= context.max_scan:
            notes.append("%s events hold a value of 255 bytes or more in %s, which the engine "
                         "cannot group; aggregated in memory" % (how_many, where))
            return None
        approximate = True
        notes.append("%s events hold a value of 255 bytes or more in %s, which the engine "
                     "cannot group, and there are more events than the scan limit of %s: they "
                     "are missing from the groups. Narrow the time range or the filter."
                     % (how_many, where, _count(context.max_scan)))
        cut[0] = True
    return columns, rows, approximate, matched


def _without_long_values(context: _Context, node: Any, caps: Any, kinds: Any, values: Any,
                         compiled: Any, indexes: List[str], start: Optional[int],
                         end: Optional[int]) -> Any:
    """`compiled` is inexact and asks `_long`. When no event in range holds a string of 255
    bytes or more in the fields concerned, the filter compiled without `_long` returns the
    same events; use it when it is exact."""
    base = caps if caps is not None else PROFILES[DEFAULT_PROFILE]
    plain = compile_engine_filter(node, base._replace(long_paths=False), kinds, values)
    if not plain.exact:
        return compiled
    asked = {"terms": {LONG_FIELD: list(compiled.long_fields)}}
    try:
        found = context.search(indexes, {"query": asked, "size": 0, "track_total_hits": True},
                               start, end)
    except EngineError as err:
        if err.status is None:
            raise
        return compiled
    return plain if _reported_total(found) == 0 else compiled


def _compile_filter(context: _Context, node: Any, caps: Any, kinds: Any, values: Any,
                    indexes: List[str], start: Optional[int],
                    end: Optional[int]) -> Tuple[Any, Optional[str]]:
    """The filter compiled for the engine in the form that costs least here, and a note
    that says which form it is when there was a choice.

    A glob such as `host=*0007.example.com` has pieces the engine looks up (`example
    com`) and one it can only find by walking every term (`*0007`). The cheap form leaves
    that one out. It is used when the engine counts at most `CHEAP_CANDIDATES_MAX`
    candidates for it; with more, or when the count fails, the narrow form is used,
    which sends the piece as well. A filter without such a choice costs no request."""
    cheap = compile_engine_filter(node, caps, kinds, None, cheap=True)  # no request: no values
    if not cheap.dropped or not indexes:
        return compile_engine_filter(node, caps, kinds, values), None
    left_out = " and ".join(cheap.dropped)
    try:
        found = _reported_total(context.search(
            indexes, {"query": cheap.es_query, "size": 0, "track_total_hits": True}, start, end))
    except EngineError:
        found = None
    if found is not None and found <= CHEAP_CANDIDATES_MAX:
        return (compile_engine_filter(node, caps, kinds, values, cheap=True),
                "%s events are candidates without %s: few enough to check row by row, so the "
                "engine does not search for it" % (_count(found), left_out))
    if found is None:
        why = "the engine did not count the candidates without %s" % left_out
    else:
        why = "%s events are candidates without %s, more than %s" % (
            _count(found), left_out, _count(CHEAP_CANDIDATES_MAX))
    return compile_engine_filter(node, caps, kinds, values), why + ", so the engine searches for it too"


def _no_index_note(patterns: Iterable[Any]) -> str:
    """What to say when a search has no index to read, in the words of the query."""
    patterns = list(patterns or ())
    if not patterns:
        return "no index to search"
    written = [pattern for pattern in patterns
               if isinstance(pattern, str) and _INDEX_PATTERN.match(pattern)]
    if len(written) != len(patterns):
        return "no index that you may read matches the query; nothing was searched"
    shown = written[0] if len(written) == 1 else "(%s)" % " ".join(written)
    return "no index matches _index=%s; nothing was searched" % shown


def _plan(compiled: Any, stage: Any, caps: Any, kinds: Any, indexes: List[str],
          notes: List[str]) -> Any:
    """The pushdown plan for a first stage, or None when the engine's aggregation would
    not be what `run_stages` gives for the kinds of value the fields hold."""
    plan = plan_pushdown(stage, caps) if compiled.exact and indexes else None
    if plan is None or not (plan.group_fields or plan.numeric_fields or plan.values_fields):
        return plan
    # The engine keeps a string in timestamp form as a date: a group key comes back as
    # the instant in UTC, not as the string, and no guard finds it among numbers.
    if kinds is None:
        if plan.counted_fields or plan.values_fields:
            return None  # a boolean, a number or a timestamp would be counted or listed wrongly
        if plan.group_fields:
            notes.append("the engine cannot say which fields hold timestamps; a "
                         "group key in timestamp form is shown in UTC")
        return plan

    def held(name: str) -> set:
        return set(kinds.get(name) or ())

    dated = [name for name in plan.group_fields + plan.numeric_fields
             if "date" in held(name) or not held(name) <= _KNOWN_KINDS]
    flags = [name for name in plan.numeric_fields if "bool" in held(name)]
    listed = [name for name in plan.values_fields if not held(name) <= _TEXT_KINDS]
    if dated:
        notes.append("%s holds timestamps, which the engine groups by instant; "
                     "aggregated in memory" % ", ".join(sorted(set(dated))))
        return None
    if flags:
        notes.append("%s holds booleans, which the engine does not aggregate as "
                     "text; aggregated in memory" % ", ".join(sorted(set(flags))))
        return None
    if listed:
        notes.append("%s holds values that are not text, which the engine lists in another "
                     "form; aggregated in memory" % ", ".join(sorted(set(listed))))
        return None
    if all(held(name) <= _NUMBER_KINDS for name in plan.numeric_fields):
        plan.numbers_only()  # numbers and nothing else: no text to look for
    return plan


def _would_push_down(context: _Context, compiled: Any, stage: Any, caps: Any, kinds: Any,
                     indexes: List[str], start: Optional[int], end: Optional[int],
                     notes: List[str]) -> bool:
    """Would `_run_resolved` hand this first stage to the engine? The same plan and the
    same questions to the engine, without the aggregation itself."""
    plan = _plan(compiled, stage, caps, kinds, indexes, notes)
    if plan is None:
        return False
    try:
        allowed, long_count = _pushdown_checks(context, plan, compiled.es_query, indexes,
                                               start, end, notes)
        if allowed and long_count != 0:
            # Events the engine has no group for: read as rows when they all fit.
            matched = _reported_total(context.search(
                indexes, {"query": compiled.es_query, "size": 0, "track_total_hits": True},
                start, end)) or 0
            if matched <= context.max_scan:
                notes.append("events hold a value of 255 bytes or more in %s, which the engine "
                             "cannot group; aggregated in memory" % ", ".join(plan.long_fields))
                allowed = False
    except EngineError as err:
        if err.status is None:
            raise
        notes.append("the engine could not aggregate (%s); aggregated in memory" % (err,))
        return False
    return allowed


def _conjuncts(node: Any) -> List[Any]:
    if isinstance(node, ast.And):
        return [part for child in node.children for part in _conjuncts(child)]
    return [node]


def _names_only(node: Any, keys: Iterable[str]) -> bool:
    """Does this part of a filter name fields, and only fields among `keys`?"""
    if isinstance(node, (ast.And, ast.Or)):
        return bool(node.children) and all(_names_only(child, keys) for child in node.children)
    if isinstance(node, ast.Not):
        return _names_only(node.child, keys)
    if isinstance(node, (ast.Term, ast.Exists, ast.InValues)):
        return isinstance(node.field, str) and node.field in keys
    return False


def _on_groups(node: Any, stage: Any, caps: Any, kinds: Any, values: Any) -> Any:
    """Split a filter in front of `stats ... by keys` into the part the engine answers
    exactly and the terms it cannot answer that name only keys. Those terms say the same
    of every event of a group, so they can be asked of the groups: the engine aggregates
    the first part (narrowed by what it can tell of the second), and the groups whose
    keys fail the terms are dropped. `(engine filter, keep)` with `keep` a test of a
    record of key values, or None when the filter is not of that form.

    Only for a conjunction at the top of the filter, and only for keys that hold text
    alone (a bucket key is then the value itself). An event with several values in a key
    is in several groups, where this would be wrong: `_keep_groups` looks for that."""
    if not isinstance(stage, ast.Stats) or not stage.by or kinds is None:
        return None
    keys = [name for name in stage.by if isinstance(name, str) and name not in _RESERVED_FIELDS
            and "*" not in name and set(kinds.get(name) or ()) == set(_TEXT_KINDS)]
    if not keys:
        return None
    asked, rest = [], []
    for part in _conjuncts(node):
        if _names_only(part, keys) and not compile_engine_filter(part, caps, kinds, values).exact:
            asked.append(part)
        else:
            rest.append(part)
    if not asked:
        return None
    events = ast.MatchAll() if not rest else rest[0] if len(rest) == 1 else ast.And(tuple(rest))
    answered = compile_engine_filter(events, caps, kinds, values)
    if not answered.exact:
        return None
    narrowed = [answered.es_query] + [compile_engine_filter(part, caps, kinds, values).es_query
                                      for part in asked]
    keep = compile_predicate(asked[0] if len(asked) == 1 else ast.And(tuple(asked)))
    return dataclasses.replace(answered, es_query={"bool": {"filter": narrowed}}), keep


def _key_record(keys: List[str], values: List[Any]) -> Dict[str, Any]:
    """The key values of a group as an event: `a.b` is the field `b` of the object `a`."""
    record: Dict[str, Any] = {}
    for name, value in zip(keys, values):
        inner = record
        path = name.split(".")
        for step in path[:-1]:
            inner = inner.setdefault(step, {})
            if not isinstance(inner, dict):
                return {}
        inner[path[-1]] = value
    return record


def _keep_groups(context: _Context, plan: Any, table: Any, keep: Any, keys: List[str],
                 es_query: Dict[str, Any], indexes: List[str], start: Optional[int],
                 end: Optional[int]) -> Any:
    """Drop the groups whose keys fail `keep`. None when the rows cannot be trusted for
    that: an event with several values in a key is counted in several groups, and a
    filter keeps or drops it as a whole."""
    columns, rows, approximate, matched = table
    seen = plan.groups_seen
    if seen is None or len(seen["docs"]) != len(rows) or (plan.groups_cut and len(keys) > 1):
        return None
    holding = {"bool": {"filter": [es_query] + [{"exists": {"field": name}} for name in keys]}}
    try:
        events = _reported_total(context.search(
            indexes, {"query": holding, "size": 0, "track_total_hits": True}, start, end))
    except EngineError as err:
        if err.status is None:
            raise
        return None
    if events is None or events != sum(seen["docs"]) + seen["other"]:
        return None  # more places in groups than events: a key holds a list somewhere
    kept: List[List[Any]] = []
    total = 0
    for row, docs in zip(rows, seen["docs"]):
        if keep(_key_record(keys, row[:len(keys)])):
            kept.append(row)
            total += docs
    return columns, kept, approximate, total


def _grouped_table(context: _Context, split: Any, stage: Any, caps: Any, kinds: Any,
                   indexes: List[str], start: Optional[int], end: Optional[int], complete: bool,
                   notes: List[str], cut: List[bool]) -> Any:
    """The table for `stats ... by keys` behind a filter split by `_on_groups`, or None."""
    answered, keep = split
    plan = _plan(answered, stage, caps, kinds, indexes, notes)
    if plan is None or plan.groups_seen is None:
        return None
    table = _pushdown(context, plan, answered.es_query, indexes, start, end, complete, notes, cut)
    if table is None:
        return None
    return _keep_groups(context, plan, table, keep, list(stage.by), answered.es_query, indexes,
                        start, end)


def _later_stages(columns: List[str], rows: List[List[Any]], rest: Iterable[Any],
                  lookups: Any, now: Any) -> Tuple[Any, Any, Any]:
    """The stages after an aggregation the engine answered, run on its table.

    Returns `(columns, rows, events)` as a `Result` holds them. `run_stages` starts from
    events and cannot be handed a table. Giving it the rows as events behind a `fields`
    stage reads every cell as the leaves of a field, and one leaf is printed bare: a
    `values()` list of one value came out as the value, not as the list a row scan
    prints. So the stage handlers are driven here the way `run_stages` drives them, from
    the table itself, and each cell reaches the next stage as the aggregation gave it.
    """
    records: List[Dict[str, Any]] = [dict(zip(columns, row)) for row in rows]
    names: Optional[List[str]] = list(columns)
    state = _StageContext(lookups, now)
    for stage in rest:
        handler = _STAGE_HANDLERS.get(type(stage))
        if handler is None:
            raise QueryError("unknown pipeline stage %r" % (stage,))
        records, names = handler(stage, records, names, state)
    if names is None:
        return None, None, records
    return list(names), [[record.get(name) for name in names] for record in records], None


def _index_key(stage: Any) -> Any:
    """For a first stage that groups by `_index`: `(the stage without that key, the place
    of the key in a row, the number of keys in a row)`. None for any other stage."""
    if isinstance(stage, ast.Stats):
        by = tuple(stage.by or ())
        if by.count(INDEX_FIELD) != 1:
            return None
        at = by.index(INDEX_FIELD)
        return dataclasses.replace(stage, by=by[:at] + by[at + 1:]), at, len(by)
    if isinstance(stage, ast.Timechart) and stage.by == INDEX_FIELD:
        return dataclasses.replace(stage, by=None), 1, 2  # rows start with the bucket
    return None


def _row_order(value: Any) -> Tuple[int, Any]:
    return sort_key(value) or (2, "")  # as `run_stages` orders the keys of its groups


def _run_by_index(context: _Context, node: Any, stages: Tuple[Any, ...], indexes: List[str],
                  start: Optional[int], end: Optional[int], limit: int, complete: bool,
                  plan_only: bool, key: Any, why: List[str]) -> Optional[Result]:
    """A first stage that groups by `_index`, answered with one aggregation per index.

    A group lies in one index, so nothing is merged across requests: the stage without
    the key runs on each index as it would for a query on that index alone, and the name
    of the index goes into each row at the place of the key. The rows are then ordered by
    their keys as `run_stages` orders its groups. None when an index cannot be aggregated
    by the engine: the caller then reads the events of all of them, as before, and `why`
    holds what the engine could not do for that index.

    The result is exact when every part is; `approximate` and `partial` are true when
    they are for a part; `matched` is the sum."""
    stage, at, keys = key
    result = Result()
    meta = result.meta
    meta["exact"] = True
    meta["more"] = False
    meta["indexes"] = list(indexes)
    notes: List[str] = []
    columns: Optional[List[str]] = None
    rows: List[List[Any]] = []
    matched, approximate, partial = 0, False, False
    for name in indexes:
        part = _run_resolved(context, node, (stage,), [name], start, end, limit, complete, (),
                             plan_only, engine_only=True)
        if not part.meta.get("pushdown"):
            why.extend(note for note in part.meta.get("notes") or ()
                       if note.endswith("aggregated in memory"))
            return None
        meta["exact"] = meta["exact"] and bool(part.meta.get("exact"))
        notes.extend(note for note in part.meta.get("notes") or () if note not in notes)
        if plan_only:
            continue
        approximate = approximate or bool(part.meta.get("approximate"))
        partial = partial or bool(part.meta.get("partial"))
        found = part.meta.get("matched") or 0
        matched += found
        if columns is None:
            columns = list(part.columns[:at]) + [INDEX_FIELD] + list(part.columns[at:])
        if keys == 1 and found == 0:
            continue  # `stats` without keys has a row for no event; a group has none
        rows.extend(list(row[:at]) + [name] + list(row[at:]) for row in part.rows)
    notes.append("grouped by _index: answered with one aggregation per index (%s)"
                 % ("1 index" if len(indexes) == 1 else "%s indexes" % _count(len(indexes))))
    meta["notes"] = notes
    meta["pushdown"] = True
    if plan_only:
        meta["plan"] = "engine"
        return result
    rows.sort(key=lambda row: tuple(_row_order(value) for value in row[:keys]))
    rest = stages[1:]
    if rest:
        result.columns, result.rows, result.events = _later_stages(
            columns or [], rows, rest, context.lookups, context.now)
    else:
        result.columns, result.rows = columns, rows
    meta["approximate"] = approximate
    meta["matched"] = matched
    meta["partial"] = partial
    return result


#: Stages that give one row for each row they get, in the same order.
_ROW_FOR_ROW = (ast.Eval, ast.Fields, ast.Rename, ast.Rex, ast.Lookup)


def _events_needed(stages: Tuple[Any, ...], limit: int) -> Optional[int]:
    """How many of the newest matching events the stages can use, when that is known
    before they run; None when they need every one.

    `... | head 2 | fields a, b` uses two events and `... | fields a, b | head 2` as
    well: every stage before the `head` gives one row for each row. Stages that only do
    that and leave events as events (`eval`, `rename`, `rex`, `lookup`, `fields - a`) use
    as many events as the caller shows, and one more that says whether there are more.
    A table, as `fields a, b` gives, has no such limit: every row of it is returned."""
    table = False
    for stage in stages:
        if isinstance(stage, ast.Head):
            return max(int(stage.n), 0)
        if isinstance(stage, ast.Join):
            if stage.kind != "left":
                return None
        elif not isinstance(stage, _ROW_FOR_ROW):
            return None
        if isinstance(stage, ast.Fields) and not stage.drop:
            table = True
    return None if table else limit + 1


#: Stages that read the leaves of the fields they name and nothing else of an event. They
#: cannot hand on a value that lies below a name: `eval u = user` is null when `user` is an
#: object, `fields user` an empty column, and a join or a lookup adds the columns of its
#: table and reads one leaf of the event. `rename` is not one of them: it moves whatever
#: the name holds, an object with everything in it. A stage that is not listed here,
#: one newer than this list too, is taken to move values.
_LEAVES_ONLY = (ast.Stats, ast.Timechart, ast.Top, ast.Sort, ast.Head, ast.Tail, ast.Where,
                ast.Eval, ast.Dedup, ast.Rex, ast.Fields, ast.Lookup, ast.Join)
#: How many events are masked between two looks at the deadline of the search.
_MASK_RUN = 1024


def _moves_values(stages: Iterable[Any]) -> bool:
    """Can one of these stages put a value under another name without naming the field
    that holds it? See `_LEAVES_ONLY`."""
    return any(not isinstance(stage, _LEAVES_ONLY) for stage in stages)


def _seen(context: _Context, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The events as the caller may see them: each one through `execute`'s `mask`.

    A mask names paths, and a path is where a value lies in the stored event. So the
    mask is applied here, to the events as they were read, before anything can move a
    value: a stage that moves the object above a hidden field (`rename user as u`), and
    the table a subquery hands on with whole events in it (a `join`, a `let`, a set,
    `toscalar`). Removing hidden fields from the result afterwards, by name, finds
    nothing under the new name. Without a mask the events are returned as they are."""
    mask = context.mask
    if mask is None or not events:
        return events
    shown: List[Dict[str, Any]] = []
    for first in range(0, len(events), _MASK_RUN):
        searchguard.check()
        shown.extend(mask(event) for event in events[first:first + _MASK_RUN])
    return shown


def _run_resolved(context: _Context, node: Any, stages: Tuple[Any, ...], indexes: List[str],
                  start: Optional[int], end: Optional[int], limit: int, complete: bool,
                  patterns: Tuple[Any, ...] = (), plan_only: bool = False,
                  engine_only: bool = False, after: Any = None, inner: bool = False) -> Result:
    """Run a filter and its stages on these indexes. With `engine_only`, no event is read:
    when the engine cannot aggregate the first stage, the result has no table, `pushdown`
    is false and the notes say why. `after`: see `execute`; only for a query without
    stages. `inner`: this is a subquery, whose result is handed on inside the query; its
    events are masked here (`_seen`), as nothing masks them later. The events the main
    query returns are masked by the caller that gave the mask."""
    unshared: List[str] = []  # why a group by `_index` is not one aggregation per index
    key = _index_key(stages[0]) if stages and indexes and not engine_only else None
    if key is not None and len(indexes) > MAX_INDEX_AGGREGATIONS:
        unshared.append("grouping by _index over %s indexes, more than %s: the events are read "
                        "and grouped in memory"
                        % (_count(len(indexes)), _count(MAX_INDEX_AGGREGATIONS)))
    elif key is not None:
        answered = _run_by_index(context, node, stages, indexes, start, end, limit, complete,
                                 plan_only, key, unshared)
        if answered is not None:
            return answered
    if node is None:
        node = ast.MatchAll()
    if context.restrict is not None:
        node = context.restrict if isinstance(node, ast.MatchAll) \
            else ast.And((context.restrict, node))
    # `=`, `!=` and `in` on a timestamp compare instants, whatever spelling the query uses.
    node = same_instant(node)
    caps = context.caps(indexes)
    fields = _filter_fields(node)
    if stages:
        fields |= _stage_fields(stages[0])
    kinds = context.field_kinds(indexes, fields, start, end)
    # Values can only be listed for an index with `_long`: without it nothing rules out a
    # string of 255 bytes or more, which no list shows.
    values = None
    if indexes and kinds is not None and (caps is None or getattr(caps, "long_paths", True)):
        values = _Values(context, indexes, start, end)
    compiled, form = _compile_filter(context, node, caps, kinds, values, indexes, start, end)
    if not compiled.exact and compiled.long_fields and indexes:
        compiled = _without_long_values(context, node, caps, kinds, values, compiled, indexes,
                                        start, end)
    predicate = compile_predicate(node)
    verify = None if compiled.exact else predicate
    limit = max(int(limit), 0)
    result = Result()
    meta = result.meta
    meta["exact"] = compiled.exact
    meta["more"] = False
    meta["notes"] = list(compiled.notes)
    if form and any("narrowed through" in note for note in compiled.notes):
        meta["notes"].append(form)  # (a glob the values answered exactly has no note left)
    meta["indexes"] = list(indexes)
    if not indexes:
        meta["notes"].append(_no_index_note(patterns))
    meta["notes"].extend(note for note in unshared if note not in meta["notes"])

    head_only = len(stages) == 1 and isinstance(stages[0], ast.Head)
    # Terms the engine cannot answer that name only group-by keys are asked of the groups.
    split = _on_groups(node, stages[0], caps, kinds, values) \
        if stages and indexes and not compiled.exact else None
    if plan_only:
        meta["plan"] = "events"
        if stages and not head_only:
            meta["pushdown"] = _would_push_down(context, compiled, stages[0], caps, kinds, indexes,
                                                start, end, meta["notes"])
            if split is not None and not meta["pushdown"]:
                # Only the aggregation shows whether a key holds a list: run it.
                tried: List[str] = []
                if _grouped_table(context, split, stages[0], caps, kinds, indexes, start, end,
                                  complete, tried, [False]) is not None:
                    meta["pushdown"], meta["exact"] = True, True
                    meta["notes"] = list(split[0].notes) + tried
            meta["plan"] = "engine" if meta["pushdown"] else "rows"
        return result
    if not stages or head_only:
        want = min(limit, max(int(stages[0].n), 0)) if head_only else limit
        scan = _read_events(context, indexes, compiled.es_query, start, end, verify, want,
                            None if stages else after)
        result.events = _seen(context, scan.events) if inner else scan.events
        if not stages:
            result.cursor = scan.cursor
        meta["matched"] = len(scan.events)
        if compiled.exact and scan.total is not None:
            meta["matched"] = max(scan.total, len(scan.events))  # the engine's count is the truth
        elif scan.unread:
            meta[_STOPPED_COUNT] = True  # the events found so far: see `_uncounted`
        # `head n` up to the limit asked for n events and got them: nothing was cut
        # short. Only a `head` above the limit, or no `head`, leaves rows unreturned.
        cut_by_limit = not head_only or max(int(stages[0].n), 0) > limit
        meta["more"] = scan.partial or (scan.unread and cut_by_limit)
        meta["scanned"] = scan.scanned
        meta["partial"] = scan.partial
        meta["notes"].extend(scan.notes)
        return result

    plan = _plan(compiled, stages[0], caps, kinds, indexes, meta["notes"])
    if plan is not None or split is not None:
        cut = [False]
        if plan is not None:
            table = _pushdown(context, plan, compiled.es_query, indexes, start, end, complete,
                              meta["notes"], cut)
        else:
            tried = []  # type: List[str]
            table = _grouped_table(context, split, stages[0], caps, kinds, indexes, start, end,
                                   complete, tried, cut)
            if table is not None:
                # Every term was answered: by the engine, or of the groups.
                meta["exact"] = True
                meta["notes"] = list(split[0].notes) + tried
            cut = cut if table is not None else [False]
        if table is not None:
            columns, rows, approximate, matched = table
            rest = stages[1:]
            if rest:
                result.columns, result.rows, result.events = _later_stages(
                    columns, rows, rest, context.lookups, context.now)
            else:
                result.columns, result.rows = columns, rows
            meta["pushdown"] = True
            meta["approximate"] = approximate
            meta["matched"] = matched
            meta["partial"] = cut[0]
            return result
    if engine_only:
        return result

    # Reading stops where the stages stop looking: `head` after stages that give a row
    # for each row needs that many events, not every event that matches.
    scan = _read_events(context, indexes, compiled.es_query, start, end, verify,
                        _events_needed(stages, limit))
    if inner or _moves_values(stages):
        # Before a stage can move a hidden value to a name the mask does not know.
        scan.events = _seen(context, scan.events)
    table = run_stages(scan.events, stages, context.lookups, context.now)
    result.columns, result.rows, result.events = table.columns, table.rows, table.events
    if result.events is not None:
        meta["more"] = scan.partial or len(result.events) > limit
        result.events = result.events[:limit]
    meta["matched"] = len(scan.events)
    if compiled.exact and scan.total is not None:
        meta["matched"] = max(scan.total, len(scan.events))  # the engine's count is the truth
    elif scan.unread:
        meta[_STOPPED_COUNT] = True  # the events found so far: see `_uncounted`
    meta["scanned"] = scan.scanned
    meta["partial"] = scan.partial
    meta["notes"].extend(scan.notes)
    return result


def _uncounted(meta: Dict[str, Any]) -> None:
    """Take the number of a count that stopped out of `matched`, when nothing else in
    `meta` says that it is not the total.

    A read stops at as many events as the stages can use: `head 5`, also behind stages
    that give a row for each row and in front of any stage (`_events_needed`). When the
    filter is checked row by row, or the engine gave no count of its own, `matched` is
    then the events found by that moment: 5, for a filter that matches 3,000. A result
    cut by its limit or by the scan limit says so with `more`, and whoever reads
    `matched` knows to read it as "so many so far". A `head` that had its rows is whole:
    `more` is false, and the same number read as the count of every matching event, in
    the answer, in the caller's history and in everything that quotes either. So that
    result has no `matched`: it is None, and `at_least` holds the number.

    A read that stopped at the last hit the engine had counted left nothing unchecked
    (`_Scan.unread`): its number is the total and stays."""
    if meta.pop(_STOPPED_COUNT, False) and not meta.get("more"):
        meta["at_least"] = meta["matched"]
        meta["matched"] = None


def _run_query(context: _Context, query: Any, start: Optional[int], end: Optional[int],
               limit: int, depth: int, scope: Dict[str, Tuple[str, Any]], complete: bool) -> Result:
    if not isinstance(query, ast.Query):
        raise QueryError("execute needs a parsed query, not %r" % (query,))
    indexes = context.indexes(query.indexes)  # first: a forbidden index stops everything
    scope = dict(scope)
    resolver = _Resolver(context, scope, depth)
    own: set = set()
    for let in query.lets or ():
        resolver.bind(let, own)
    node = resolver.rewrite(query.filter)
    stages = tuple(resolver.rewrite(stage) for stage in (query.stages or ()))
    main = depth == 0
    patterns = context.asked if main and context.asked is not None else tuple(query.indexes or ())
    return _run_resolved(context, node, stages, indexes, start, end, limit, complete,
                         patterns, context.plan_only and main,
                         after=context.after if main else None, inner=not main)


def execute(query: Any, engine: Any, start: Optional[int], end: Optional[int], limit: int = 100,
            max_scan: int = 200000, lookups: Optional[Dict[str, Any]] = None, now: Any = None,
            restrict: Any = None, allowed_indexes: Optional[Iterable[str]] = None,
            asked_indexes: Optional[Iterable[str]] = None, after: Any = None,
            mask: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None) -> Result:
    """Run a parsed query and return a `Result` with every `meta` field filled.

    start, end: the time range in epoch seconds (start inclusive, end exclusive), or None.
    limit: the most events to return (any size; `meta["more"]` says whether more match).
    max_scan: the most hits to read from the engine. When it stops a read, `meta["partial"]`
        and `meta["more"]` are true, `meta["exact"]` is false and a note says how much was read.
    lookups: lookup tables by name; each a list of row dicts or an object with `rows()`
        (and optionally `lookup(key)`).
    now: epoch seconds for `now()`.
    restrict: a filter node AND-ed into the main query and every subquery (access control).
    allowed_indexes: the index names the caller may read (None for all); it applies to the
        main query and every subquery, and asking for another index by name is a QueryError.
    asked_indexes: the `_index` patterns as the user wrote them, for a caller that has
        already put index names in their place in the query. Only used in the note for a
        search that has no index to read.
    after: the `cursor` of an earlier result of the same query, range and indexes. The
        events that follow that one are returned, newest first, so a caller reads on past
        `limit` without losing or repeating an event, also among events that share a
        timestamp. `meta["matched"]` then counts the events of this read only. Only for a
        query without stages; anything else is a QueryError.
    mask: for a caller who may not see every field (access control): a function that
        takes an event as it was read and returns it as the caller may see it. It is
        applied to the events of every subquery, at every depth, and to the events of
        the main query before a stage that can move a value to another name (`_seen`,
        `_LEAVES_ONLY`). The events and the table that are returned are NOT masked
        here: the caller masks its result by name, as it must for the columns the
        engine aggregated. The filter is answered on the stored events; a caller with
        a mask refuses a filter that names a hidden field before it comes here.
    """
    began = time.monotonic()
    context = _Context(engine, start, end, max_scan, lookups, now, restrict, allowed_indexes,
                       asked_indexes, mask=mask)
    if after is not None:
        if getattr(query, "stages", None) or _cursor(after) is None:
            raise QueryError("`after` continues a query without stages and takes the "
                             "cursor of its earlier result, not %r" % (after,))
        context.after = _cursor(after)
    with one_view(engine):
        result = _run_query(context, query, start, end, limit, 0, {}, False)
    _engine_times(result)
    result.meta.setdefault("more", False)
    if context.unacknowledged:
        result.meta["unacknowledged"] = True
        result.meta["partial"] = True
        result.meta["notes"].append(
            "Some segments have no receipt and were omitted. A write may still be in "
            "progress. Retry the search and check the index with trailgrep engine repair "
            "if this persists.")
    if result.meta.get("partial"):
        # The result does not cover every matching event: never call it exact or whole.
        result.meta["exact"] = False
        result.meta["more"] = True
        if not result.meta.get("notes"):
            result.meta["notes"] = ["a read of the engine stopped early; the result is incomplete"]
    _uncounted(result.meta)  # after `more` is final
    result.meta["engine_queries"] = context.engine_queries
    result.meta["engine_ms"] = int(round(context.engine_ms))
    result.meta["total_ms"] = int(round((time.monotonic() - began) * 1000.0))
    return result


def _as_engine_time(value: Any) -> Any:
    kind = value.__class__
    if kind is str:
        if len(value) == 24 and value[19] == "." and value[23] == "Z" and _ROW_TIME.match(value):
            head = value[:23].rstrip("0")
            return (head[:-1] if head.endswith(".") else head) + "Z"
        return value
    if kind is list:
        return [_as_engine_time(item) for item in value]
    if kind is dict:
        return dict((key, _as_engine_time(item)) for key, item in value.items())
    return value


def _engine_times(result: Result) -> None:
    """One spelling for every time in a result: the engine's, which the `_time` of an
    event already has (`2012-03-16T12:30:05.51Z`, `2012-03-16T12:30:00Z`). `run_stages`
    prints `earliest()`, `latest()`, the buckets of `timechart` and `time_bucket` with
    three fraction digits; here they lose their trailing zeros, pushed down or not."""
    if result.rows is not None:
        result.rows = [[_as_engine_time(cell) for cell in row] for row in result.rows]
    if result.events is not None:
        result.events = [_as_engine_time(event) for event in result.events]


def explain(query: Any, engine: Any, start: Optional[int], end: Optional[int],
            max_scan: int = 200000, lookups: Optional[Dict[str, Any]] = None, now: Any = None,
            restrict: Any = None, allowed_indexes: Optional[Iterable[str]] = None,
            asked_indexes: Optional[Iterable[str]] = None,
            mask: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None
            ) -> Dict[str, Any]:
    """How `execute` would run this query with the same arguments, without reading events
    and without aggregating:

        {"plan": "events" | "engine" | "rows", "pushdown": bool, "exact": bool,
         "indexes": [...], "notes": [...], "engine_queries": int}

    `plan` is `engine` when the first stage would be aggregated by the engine, `rows`
    when matching events would be read and aggregated in memory, `events` for a query
    that returns events. It is decided by the code `execute` runs: the filter compiled for
    the kinds of value the fields hold in these indexes and this range, the pushdown plan,
    and the questions `execute` asks the engine first (text among numbers, values of 255
    bytes or more, lists under `count(f)`). That costs a few small requests. Subqueries
    are run, as their results are part of the filter. Two things only show when the
    aggregation itself runs: a list of groups cut at its size limit (then `execute` reads
    rows when there are at most `max_scan` of them) and an engine that refuses the request.
    For a filter with terms on group-by keys that are asked of the groups, the aggregation
    is run here too: only it shows whether a key holds a list in some event. `mask` is
    `execute`'s: the subqueries that are run hand on what that caller may see."""
    context = _Context(engine, start, end, max_scan, lookups, now, restrict, allowed_indexes,
                       asked_indexes, plan_only=True, mask=mask)
    meta = _run_query(context, query, start, end, 0, 0, {}, False).meta
    return {"plan": meta.get("plan", "events"), "pushdown": bool(meta.get("pushdown")),
            "exact": bool(meta.get("exact")), "indexes": list(meta.get("indexes") or ()),
            "notes": list(meta.get("notes") or ()), "engine_queries": context.engine_queries}


def will_push_down(query: Any, engine: Any, start: Optional[int] = None,
                   end: Optional[int] = None, **more: Any) -> bool:
    """Will `execute` hand the first stage of this query to the engine? See `explain`,
    which takes the same arguments. `plan_pushdown` alone cannot say: it knows neither
    the filter nor what the fields hold."""
    return explain(query, engine, start, end, **more)["pushdown"]


class _CallableModule(types.ModuleType):
    """`trailgrep.query.execute` is both this module and, through the package's lazy names, the
    function. Python binds the module to that name whenever the module is imported by its
    full path, which would hide the function. Calling the module runs the function, so
    `from trailgrep.query import execute; execute(...)` works in either case."""

    def __call__(self, *args: Any, **kwargs: Any) -> Result:
        return execute(*args, **kwargs)


sys.modules[__name__].__class__ = _CallableModule
