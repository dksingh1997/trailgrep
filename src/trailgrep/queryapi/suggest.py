"""Autocomplete for the search box: `POST /v1/query/suggest`.

    Suggester(catalogue).suggest(app, request, text, cursor, start, end, recent=[...])

`cursor.py` says what is being typed; this module finds the candidates and ranks them.

| context | candidates | reads events |
|---|---|---|
| field, operator, by, column, function | the field catalogue, or the columns of the table the stages before the cursor produce | once, only when the catalogue is not cached |
| value | the field's most frequent values, from `top` over the rest of the filter | once |
| stage, aggregate, function names, keywords | `vocabulary.py` | never |

What one request costs. It makes at most one `app.query` call, and the query is written
so that the executor answers it with one search that reads rows or aggregates: a
catalogue sample (rows), or a `top` the engine aggregates (on the `slim` profile a field
outside `ecs` has no value column to aggregate, and its `top` is counted from one page of
rows, at most `VALUE_MAX_SCAN` events). Besides that search the
executor only keeps its books, and those calls read no row and build no aggregation: a
lookup of field types, and at most `BOOKKEEPING_SEARCHES` counts (does any event hold a
value too long for the engine's value columns?). `meta["engine_queries"]` of the result
is the total.

That holds because a value lookup only sends filter text the engine answers on its own
on the indexes searched. `_engine_exact` checks that with the compiler, without a call
to the engine. Text that fails the check is left out and applied here instead:

- what was typed (`eventName=con`): where the index keeps no tokens for each field (the
  `lean`, `compact` and `slim` profiles), "contains con" would make the executor fetch the
  field's values first, a second aggregation. Then the `top` is not narrowed; it asks
  for `WIDE_CANDIDATES` values and they are matched against what was typed in memory;
- the rest of the filter, when it would cost the same: the values offered are then the
  field's values in the time range, not only those beside the other terms.

Two things are outside the suggester's hands, and both are bounded. The caller's
restriction filter is added by the server. When the index cannot answer it alone (a
`field:word` term on `lean`, `compact` or `slim`), the executor pays for it as in any query of
that caller: a list of values for each such term (at most `trailgrep.query.execute`'s
`MAX_EXPANSIONS`, each one aggregation), or a row check, which `VALUE_MAX_SCAN` keeps
to one page of hits. And where an event in range does hold a value of 255 bytes or more
in a field of the query, the executor checks rows: again one page.

Ranking: an exact match, then names that start with what was typed, then names with a
path segment that starts with it (`arn` finds `userIdentity.arn`), then names that
contain it. Inside each group the caller's recently used fields come first, then the
candidates' own order (most filled fields first, most frequent values first).
"""

import re
import threading
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..engine import DEFAULT_PROFILE, PROFILES, EngineError
from ..query import QueryError, ast
from . import vocabulary
from .cursor import Cursor, cursor_context
from .errors import QueryApiError
from .fields import (DEFAULT_SAMPLE, Catalogue, FieldCatalogue, builtin_description,
                     field_hidden)
from .indexes import searched_indexes, shared_caps
from .timerange import resolve_range

__all__ = ["Suggester", "RecentFields", "rank", "quote_value", "field_text", "table_columns",
           "query_fields", "named_indexes", "DEFAULT_LIMIT", "MAX_LIMIT", "VALUE_CANDIDATES",
           "WIDE_CANDIDATES", "VALUE_MAX_SCAN", "BOOKKEEPING_SEARCHES"]

DEFAULT_LIMIT = 20
MAX_LIMIT = 50
VALUE_CANDIDATES = 100
#: Values asked for when what was typed cannot narrow the lookup in the engine.
WIDE_CANDIDATES = 1000
VALUE_MAX_SCAN = 10000
#: The most count-only searches the executor adds to a value lookup: one for the fields
#: of the filter, one for the field whose values are listed.
BOOKKEEPING_SEARCHES = 2
#: A longer value is no use in a search box.
VALUE_MAX_CHARS = 200
RECENT_FIELDS = 50

_SAFE_VALUE = re.compile(r"[A-Za-z0-9_.\-/:@+=%#~]+\Z")
_KEYWORD = re.compile(r"(and|or|not|in|let)\Z", re.I)
_CIDR = re.compile(r"[0-9a-fA-F:.]+/\d{1,3}\Z")
_PLAIN_SEGMENT = re.compile(r"[A-Za-z0-9_@%\-]+\Z")
_ONE_TOKEN = re.compile(r"[^\W_]+\Z")
_NARROWABLE = re.compile(r"[^\s()|\"'`*?,\\]+\Z")
_SPLIT = re.compile(r"[._\-]")
_TIME_BOUND = re.compile(r"\s*(?:(?:earliest|latest)=\S+\s*)+", re.I)
_JOINER_BEFORE = re.compile(r"(?:^|(?<=[\s(]))(and|or|not)\s*\Z", re.I)
_JOINER_AFTER = re.compile(r"\s*(and|or)(?=\s|\Z)", re.I)
_SPANS = [("span=1m", "one bucket per minute"), ("span=5m", "one bucket per five minutes"),
          ("span=1h", "one bucket per hour"), ("span=1d", "one bucket per day")]
_EQUALS_FIELDS = frozenset(("_index", "_type"))


def quote_value(value: Any) -> str:
    """The value as filter text that is read literally: quoted unless every character is
    plainly part of a word (a `*` would otherwise match as a wildcard)."""
    text = value if isinstance(value, str) else _leaf_text(value)
    if text and _SAFE_VALUE.match(text) and not _KEYWORD.match(text) \
            and not _CIDR.match(text) and not text.startswith("-"):
        return text
    out = ['"']
    for char in text:
        if char in '\\"':
            out.append("\\" + char)
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif char < " " or char == "\x7f":
            out.append("\\u%04x" % ord(char))
        else:
            out.append(char)
    return "".join(out) + '"'


def _leaf_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return repr(value) if isinstance(value, float) else str(value)


def field_text(name: str) -> str:
    """A field path as query text; a segment with other characters goes in backticks."""
    return ".".join(part if _PLAIN_SEGMENT.match(part) else "`%s`" % part.replace("`", "")
                    for part in name.split("."))


def rank(items: Iterable[Dict[str, Any]], prefix: str, limit: int = DEFAULT_LIMIT,
         recent: Sequence[str] = ()) -> List[Dict[str, Any]]:
    """The items that match `prefix`, best first (see the module docstring). An empty
    prefix keeps every item."""
    needle = (prefix or "").lower()
    recency = dict((name, number) for number, name in enumerate(recent))
    scored = []
    for order, item in enumerate(items):
        name = item["text"].lower()
        if not needle or name.startswith(needle):
            group = 0 if needle and name == needle else 1
        elif any(part.startswith(needle) for part in _SPLIT.split(name)):
            group = 2
        elif needle in name:
            group = 3
        else:
            continue
        scored.append((group, recency.get(item["text"], len(recency)), order, item))
    scored.sort(key=lambda entry: entry[:3])
    return [entry[3] for entry in scored[:max(limit, 0)]]


def table_columns(stages: Sequence[Any]) -> Optional[List[str]]:
    """The column names after these stages, or None while the rows are still events."""
    columns = None  # type: Optional[List[str]]
    for stage in stages:
        if isinstance(stage, ast.Stats):
            columns = list(stage.by) + [agg.alias for agg in stage.aggs]
        elif isinstance(stage, ast.Timechart):
            columns = ["_time"] + ([stage.by] if stage.by else []) + [a.alias for a in stage.aggs]
        elif isinstance(stage, ast.Top):
            columns = list(stage.fields) + ["count", "percent"]
        elif columns is None:
            continue
        elif isinstance(stage, ast.Fields):
            columns = [name for name in columns if name not in stage.names] if stage.drop \
                else list(stage.names)
        elif isinstance(stage, ast.Rename):
            renamed = dict(stage.pairs)
            columns = [renamed.get(name, name) for name in columns]
        elif isinstance(stage, ast.Eval) and stage.name not in columns:
            columns = columns + [stage.name]
        elif isinstance(stage, ast.Rex):
            try:
                groups = list(re.compile(stage.pattern.replace("(?<", "(?P<")).groupindex)
            except re.error:
                groups = []
            columns = columns + [name for name in groups if name not in columns]
    return columns


def query_fields(query: Any) -> List[str]:
    """The event fields a parsed query names: its filter terms and the grouping and
    aggregate fields of its first stage. This is what "recently used" remembers."""
    found = []  # type: List[str]

    def add(name: Any) -> None:
        if isinstance(name, str) and name and "*" not in name and name not in found:
            found.append(name)

    def walk(node: Any) -> None:
        if isinstance(node, (ast.And, ast.Or)):
            for child in node.children:
                walk(child)
        elif isinstance(node, ast.Not):
            walk(node.child)
        elif isinstance(node, (ast.Term, ast.Exists, ast.InSet, ast.InValues)):
            add(node.field)

    walk(getattr(query, "filter", None))
    stages = getattr(query, "stages", ()) or ()
    first = stages[0] if stages else None
    if isinstance(first, (ast.Stats, ast.Timechart)):
        for name in ([first.by] if isinstance(first, ast.Timechart) else first.by):
            add(name)
        for agg in first.aggs:
            add(agg.field)
    elif isinstance(first, ast.Top):
        for name in first.fields:
            add(name)
    return found


class RecentFields(object):
    """The fields each caller used lately, newest first. Kept in memory; the service
    refills it from the stored query history after a restart."""

    def __init__(self, size: int = RECENT_FIELDS):
        self.size = size
        self._lock = threading.Lock()
        self._by_owner = {}  # type: Dict[str, List[str]]

    def known(self, owner: str) -> bool:
        with self._lock:
            return owner in self._by_owner

    def get(self, owner: str) -> List[str]:
        with self._lock:
            return list(self._by_owner.get(owner, ()))

    def note(self, owner: str, names: Iterable[str]) -> None:
        """Put `names` at the front, the first of them first."""
        fresh = []  # type: List[str]
        for name in names:
            if name not in fresh:
                fresh.append(name)
        with self._lock:
            kept = [name for name in self._by_owner.get(owner, ()) if name not in fresh]
            self._by_owner[owner] = (fresh + kept)[:self.size]


def _item(text: str, kind: str, detail: str, insert: Optional[str] = None) -> Dict[str, Any]:
    return {"text": text, "kind": kind, "detail": detail,
            "insert": text if insert is None else insert}


def _percent(share: float) -> str:
    return "%d%%" % int(round(share * 100)) if share >= 0.01 or share == 0 else "<1%"


def _parse_fragment(fragment: str, nested: bool) -> Optional[Any]:
    """The parsed fragment, or None when it does not parse. Inside a subquery the leading
    `earliest=` and `latest=` are not query text."""
    if nested:
        bounds = _TIME_BOUND.match(fragment)
        fragment = fragment[bounds.end():] if bounds else fragment
    try:
        from ..query import parse
        return parse(fragment)
    except (QueryError, RecursionError):
        return None


def named_indexes(text: str) -> Tuple[str, ...]:
    """The index names and patterns the text names, read loosely: the text need not parse."""
    found = []  # type: List[str]
    for match in re.finditer(r"(?:^|[\s(])(?:_index|@index)\s*=\s*(\(([^)]*)\)|[^\s()|\"']+)",
                             text):
        names = match.group(2) if match.group(2) is not None else match.group(1)
        for name in re.split(r"[\s,]+", names):
            if name and name not in found:
                found.append(name)
    return tuple(found)


def _engine_exact(node: Any, caps: Any) -> bool:
    """True when the engine answers this filter on its own on indexes with `caps`, so the
    executor neither fetches a list of values nor checks rows for it. Values of 255 bytes
    or more are left aside: the executor rules them out with one count. No engine call."""
    if isinstance(node, ast.MatchAll):
        return True
    from ..query import compile_engine_filter
    base = caps if caps is not None else PROFILES[DEFAULT_PROFILE]
    try:
        return bool(compile_engine_filter(node, base._replace(long_paths=False)).exact)
    except (QueryError, RecursionError):
        return False


def _unreadable(err: Exception) -> bool:
    """True for an error that means "nothing to offer here": the text does not parse, the
    field is masked, the index is missing or outside the caller's scope, or the engine
    is down. Autocomplete then answers with what it knows; anything else is a fault."""
    return isinstance(err, (QueryError, EngineError, QueryApiError)) \
        or getattr(err, "status", None) in (400, 403, 404)


class Suggester(object):
    def __init__(self, catalogue: FieldCatalogue):
        self.catalogue = catalogue

    # -- the endpoint ------------------------------------------------------------

    def suggest(self, app: Any, request: Any, text: Any, cursor: Any = None, start: Any = None,
                end: Any = None, limit: int = DEFAULT_LIMIT, recent: Sequence[str] = (),
                sample: int = DEFAULT_SAMPLE, indexes: Sequence[str] = ()) -> Dict[str, Any]:
        """`{"context", "cursor", "items", "replace"}`: what is expected at the cursor
        (`field`, `value`, `stage` ...), the detail of that (prefix, field, operator,
        stage), the suggestions, best first, and the range of the text one of them
        replaces. `recent` is the caller's recently used fields, newest first; `start`
        and `end` are as the caller wrote them. `indexes` are the indexes to look in
        when the text names none (the request's `index`)."""
        source = text if isinstance(text, str) else ""
        limit = max(1, min(int(limit), MAX_LIMIT))
        chosen = tuple(indexes or ())
        loaded = {}  # type: Dict[str, Any]

        def catalogue() -> Optional[Catalogue]:
            """The fields of the indexes the text names. Read at most once per request."""
            if "catalogue" not in loaded:
                loaded["catalogue"] = self._catalogue(app, request, source, start, end, sample,
                                                      chosen)
            return loaded["catalogue"]

        def is_field(name: str) -> bool:
            found = catalogue()
            return name in _EQUALS_FIELDS or (found is not None and found.field(name) is not None)

        context = cursor_context(source, cursor, is_field)
        items = [dict(item) for item in self._candidates(
            app, request, source, context, catalogue, list(recent), start, end, limit, chosen)]
        for item in items:
            item["replace"] = [context.start, context.end]
        return {"context": context.kind, "cursor": context.to_dict(), "items": items,
                "replace": {"start": context.start, "end": context.end}}

    # -- candidates --------------------------------------------------------------

    def _candidates(self, app: Any, request: Any, text: str, context: Cursor, catalogue: Any,
                    recent: List[str], start: Any, end: Any, limit: int,
                    chosen: Tuple[str, ...] = ()) -> List[Dict[str, Any]]:
        kind, prefix = context.kind, context.prefix
        if kind == "stage":
            return rank(vocabulary.STAGES, prefix, limit)
        if kind == "aggregate":
            spans = []  # type: List[Dict[str, Any]]
            if context.stage == "timechart" and "span" not in context.args.lower():
                spans = [_item(name, "keyword", detail, name + " ") for name, detail in _SPANS]
            return rank(spans + vocabulary.AGGREGATES, prefix, limit)
        if kind == "keyword":
            words = [_item("by", "keyword", "group by these fields", "by "),
                     _item("as", "keyword", "name the column", "as ")]
            return rank(words, prefix, limit)
        if kind == "operator":
            found = catalogue()
            entry = found.field(context.field) if found is not None else None
            numeric = entry is not None and entry["type"] in ("number", "boolean")
            ordered = vocabulary.OPERATORS[1:] + vocabulary.OPERATORS[:1] if numeric \
                else vocabulary.OPERATORS
            return [_item(op, "operator", detail) for op, detail in ordered
                    if op.startswith(prefix)][:limit]
        if kind == "value":
            return self._values(app, request, text, context, start, end, limit, chosen)
        if kind == "field":
            closing = text[context.end:context.end + 1]
            bare = closing != "" and closing in ":=<>!"
            fields = self._field_items(catalogue(), bare)
            if not prefix:
                return rank(fields, prefix, limit, recent)
            words = [_item(word, "keyword", detail, word + " ")
                     for word, detail in vocabulary.KEYWORDS]
            return rank(fields + words, prefix, limit, recent)
        if kind in ("by", "column", "function"):
            columns = self._columns(text, context)
            if columns is not None:
                names = [_item(name, "field", "column", field_text(name)) for name in columns]
                recent = []
            else:
                names = self._field_items(catalogue(), True)
            if kind != "function" and not (kind == "column" and context.stage in
                                           ("stats", "timechart")):
                return rank(names, prefix, limit, recent)
            functions = [item for item in vocabulary.FUNCTIONS if prefix or not item.get("alias")]
            if prefix:
                return rank(names + functions, prefix, limit, recent)
            share = limit - min(limit // 3, len(functions))
            return rank(names, "", share, recent) + functions[:limit - min(share, len(names))]
        return []

    def _field_items(self, catalogue: Optional[Catalogue], bare: bool) -> List[Dict[str, Any]]:
        """Field names. In filter text choosing one also types its operator, unless one
        already follows (`bare`)."""
        items = []
        names = set()
        entries = catalogue.fields if catalogue is not None else []
        # Bookkeeping fields (`_id`, `_time`) are rarely what a search starts from.
        for entry in sorted(entries, key=lambda item: item["name"].startswith("_")
                            and item["name"] != "_type"):
            name = entry["name"]
            names.add(name)
            # A built-in field says what it holds; a field of the source, how common it is.
            detail = builtin_description(name) or "%s, in %s of events" % (
                entry["type"], _percent(entry["fill_rate"]))
            operator = "=" if name in _EQUALS_FIELDS or entry["type"] in ("number", "boolean") \
                else ":"
            items.append(_item(name, "field", detail, field_text(name) + ("" if bare else operator)))
        if "_index" not in names:  # no catalogue, or no event in it: still a field to filter on
            items.append(_item("_index", "field", builtin_description("_index") or "",
                               "_index" if bare else "_index="))
        return items

    def _columns(self, text: str, context: Cursor) -> Optional[List[str]]:
        """Column names when the stages before the cursor's stage already made a table."""
        if not context.pipes:
            return None
        parsed = _parse_fragment(text[context.statement_start:context.pipes[-1]], context.nested)
        return table_columns(parsed.stages) if parsed is not None else None

    @staticmethod
    def _indexes(text: str) -> Tuple[str, ...]:
        return named_indexes(text)

    def _catalogue(self, app: Any, request: Any, text: str, start: Any, end: Any,
                   sample: int, chosen: Tuple[str, ...] = ()) -> Optional[Catalogue]:
        """The catalogue of the one index the text (or the request) names, else of every
        index the caller may read. None when it cannot be read (no such index, not
        allowed, engine down): autocomplete then offers what it knows without it."""
        named = self._indexes(text) or chosen
        index = named[0] if len(named) == 1 and "*" not in named[0] else None
        access = getattr(request, "access", None)
        if index is not None and access is not None and not access.allowed("query:run", index):
            return None
        try:
            return self.catalogue.get(app, request, index, start, end, sample)
        except Exception as err:  # noqa: BLE001 - see `_unreadable`
            if _unreadable(err):
                return None
            raise

    # -- values ------------------------------------------------------------------

    def _values(self, app: Any, request: Any, text: str, context: Cursor, start: Any, end: Any,
                limit: int, chosen: Tuple[str, ...] = ()) -> List[Dict[str, Any]]:
        field, prefix = context.field or "", context.prefix
        if field == "_index":
            return rank(self._index_items(app, request), prefix, limit)
        if not field or "*" in field or field in ("_time", "_ingest_time"):
            return []
        access = getattr(request, "access", None)
        if field_hidden(access, field):
            return []  # nothing to offer, and no lookup the server would record as denied
        scope, indexes = self._value_scope(text, context, chosen)
        for name in indexes:
            if access is not None and "*" not in name and not access.allowed("query:run", name):
                return []  # an index outside the scope: offer nothing, say nothing
        from ..query import format_query
        try:
            caps = shared_caps(app, searched_indexes(app, request, indexes))
            query = self._value_query(field, prefix, scope, indexes, caps)
            first, last = resolve_range(start, end, app.now())
            result = app.query(request, format_query(query), first, last,
                               limit=query.stages[0].n, max_scan=VALUE_MAX_SCAN,
                               source=getattr(request, "source", "api"))
        except Exception as err:  # noqa: BLE001 - see `_unreadable`
            if _unreadable(err):
                return []
            raise
        items = []
        for row in result.rows or []:
            value, count = row[0], row[1]
            shown = _leaf_text(value)
            if value is None or len(shown) > VALUE_MAX_CHARS:
                continue
            items.append(_item(shown, "value", "%d event%s" % (count, "" if count == 1 else "s"),
                               quote_value(shown)))
        ranked = rank(items, prefix, limit)
        if context.quoted:
            for item in ranked:
                if not item["insert"].startswith('"'):
                    item["insert"] = '"%s"' % item["insert"]
        return ranked

    def _value_scope(self, text: str, context: Cursor,
                     chosen: Tuple[str, ...] = ()) -> Tuple[Any, Tuple[str, ...]]:
        """`(filter, indexes)`: the rest of the filter around the term under the cursor,
        and the indexes to look in.

        The rest of the filter is used when the statement parses without the term under
        the cursor, so `_type=okta eventType:` offers Okta's event types only. The
        indexes are the ones the text names, else the request's (`chosen`)."""
        scope, indexes = ast.MatchAll(), self._indexes(text)  # type: Any, Tuple[str, ...]
        if context.stage:  # a filter term inside `where`: the filter before the first pipe
            remainder = text[context.statement_start:context.pipes[0]]
        else:
            stop = text.find("|", context.end)
            before = text[context.statement_start:context.term_start]
            after = text[context.end:len(text) if stop < 0 else stop]
            alternative = False  # `a or field:`: the rest of the filter does not narrow it
            joiner = _JOINER_BEFORE.search(before)
            while joiner:
                alternative = alternative or joiner.group(1).lower() == "or"
                before = before[:joiner.start()]
                joiner = _JOINER_BEFORE.search(before)
            joiner = _JOINER_AFTER.match(after)
            if joiner:
                alternative = alternative or joiner.group(1).lower() == "or"
                after = after[joiner.end():]
            remainder = "{{" if alternative else before + " " + after
        parsed = None if "{{" in remainder else _parse_fragment(remainder, context.nested)
        if parsed is not None and not parsed.stages and not parsed.lets \
                and not isinstance(parsed.filter, ast.Or):
            scope, indexes = parsed.filter, parsed.indexes or indexes
        return scope, tuple(indexes) or tuple(chosen)

    @staticmethod
    def _value_query(field: str, prefix: str, scope: Any, indexes: Sequence[str],
                     caps: Any = None) -> Any:
        """`<the rest of the filter> <field narrowed by what was typed> | top N field`,
        keeping only the filter text the engine answers on its own on indexes with
        `caps` (see the module docstring). Without a narrowing term for what was typed,
        N is `WIDE_CANDIDATES` and the caller matches the values itself."""
        if not _engine_exact(scope, caps):
            scope = ast.MatchAll()
        terms = [] if isinstance(scope, ast.MatchAll) else [scope]
        narrowing = None  # type: Any
        if prefix and _ONE_TOKEN.match(prefix):
            narrowing = ast.Term(field, ":", ast.Value("*%s*" % prefix))
        elif prefix and _NARROWABLE.match(prefix):
            narrowing = ast.Term(field, "=", ast.Value(prefix + "*"))
        candidates = VALUE_CANDIDATES
        if narrowing is not None and _engine_exact(
                ast.And(tuple(terms + [narrowing])) if terms else narrowing, caps):
            terms.append(narrowing)
        elif prefix:
            candidates = WIDE_CANDIDATES
        node = ast.MatchAll() if not terms else terms[0] if len(terms) == 1 else ast.And(tuple(terms))
        return ast.Query(node, (ast.Top(candidates, (field,)),), tuple(indexes))

    def _index_items(self, app: Any, request: Any) -> List[Dict[str, Any]]:
        access = getattr(request, "access", None)
        try:
            names = app.engine.list_indexes()
        except EngineError:
            return []
        return [_item(name, "value", "index") for name in names
                if access is None or access.allowed("query:run", name)]
