"""The field catalogue: which fields an index has, from a sample of its newest events.

    catalogue = FieldCatalogue()
    found = catalogue.get(app, request, "cloudtrail", "-24h", "now", sample=1000)
    found.field("eventName")     # {"name", "type", "count", "coverage", "distinct", "top"}
    found.names()                # every field name: built-in fields, then most filled first

The sample is read with `app.query`, as the caller, so a role's restriction filter and
masked fields shape what it sees. For the same reason a cached catalogue is shared only
between callers with the same data scope: the cache key holds the scope, never just the
index name. `request` may be a `Request` or a `Principal`, as for `app.query`.

For each field the catalogue gives:

- `type`: `string`, `number`, `boolean`, `timestamp` or `mixed`.
- `count`: sampled events that have the field; `coverage`: that as a share of the sample
  (the fill rate; `fill_rate` carries the same number).
- `distinct`: distinct values in the sample (a floor for the index, not an estimate).
- `top`: the most frequent values, each with the number of sampled events holding it.
- `builtin` and `description`: true and one line of help for a field the product sets
  itself (`BUILTIN_FIELDS`); false and null for a field of the source.

The built-in fields come first, in the order results show them: `_time`, then `_index`
(the index the event was read from, which the executor puts on every event it returns),
`_type`, `_id`, `_file`, `_ingest_time`. The other fields follow, most filled first.

`events` is how many events were sampled (at most `sample`, the newest in the range) and
`matched` how many the range holds, so a caller can say "from 1,000 of 52,340 events".

`build_catalogue(events)` is the pure part and can be used on any list of events.
"""

import hashlib
import json
import re
import threading
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..core.flatten import flatten, leaf_to_str
from .errors import bad_request
from .timerange import resolve_range, rfc3339

__all__ = ["FieldCatalogue", "Catalogue", "build_catalogue", "field_type", "index_term",
           "scope_key", "field_hidden", "CACHE_SECONDS", "DEFAULT_SAMPLE", "MAX_SAMPLE", "TOP_VALUES",
           "KEPT_VALUES", "META_FIELDS", "BUILTIN_FIELDS", "BUILTIN_ORDER", "builtin_description"]

CACHE_SECONDS = 60.0
MAX_CACHED = 256
DEFAULT_SAMPLE = 1000
MAX_SAMPLE = 10000
TOP_VALUES = 10     # top values shown for a field unless the caller asks for another number
KEPT_VALUES = 25    # top values a cached catalogue keeps for each field
#: The fields the product sets on every event, in the order a result, an export and the
#: catalogue show them, each with what it holds. `_index` is not stored: the executor adds
#: it to each event it returns.
BUILTIN_FIELDS = (
    ("_time", "when the event happened"),
    ("_index", "the index the event was read from"),
    ("_type", "the source type of the event, for example aws:cloudtrail"),
    ("_id", "the identifier of the event"),
    ("_file", "the object or file the event came from"),
    ("_ingest_time", "when the event was ingested"),
)
BUILTIN_ORDER = tuple(name for name, _ in BUILTIN_FIELDS)
_BUILTIN_HELP = dict(BUILTIN_FIELDS)
#: Set by ingest on every event and close to unique in each, so of no use as facets:
#: `Catalogue.to_dict` leaves them out unless asked.
META_FIELDS = ("_id", "_file", "_ingest_time", "_time")
#: A longer value is cut in `top` and marked `truncated`; it is no use as a filter value.
MAX_VALUE_CHARS = 256

_TIME_FIELDS = frozenset(("_time", "_ingest_time"))
_INDEX_NAME = re.compile(r"_?[A-Za-z][A-Za-z0-9_.\-]{0,254}\Z")


def index_term(index: Optional[str]) -> str:
    """The filter text that selects one index (`_index=name`), or `*` for every index the
    caller may read. Refuses a name that could be read as more query text."""
    if index is None:
        return "*"
    if not isinstance(index, str) or not _INDEX_NAME.match(index):
        raise bad_request("%r is not an index name." % (index,), "index")
    return "_index=%s" % index


def builtin_description(name: str) -> Optional[str]:
    """One line of help for a built-in field; None for any other field."""
    return _BUILTIN_HELP.get(name)


def _catalogue_order(present: Any) -> List[str]:
    """Built-in fields in `BUILTIN_ORDER`, then the rest, most filled first, then by name."""
    front = [name for name in BUILTIN_ORDER if name in present]
    return front + sorted((name for name in present if name not in _BUILTIN_HELP),
                          key=lambda item: (-present[item], item))


def field_type(leaves: Iterable[Any], name: str = "") -> str:
    if name in _TIME_FIELDS:
        return "timestamp"
    kinds = set()
    for leaf in leaves:
        if isinstance(leaf, bool):
            kinds.add("boolean")
        elif isinstance(leaf, (int, float)):
            kinds.add("number")
        else:
            kinds.add("string")
    if len(kinds) == 1:
        return kinds.pop()
    return "mixed" if kinds else "string"


def build_catalogue(events: Iterable[Dict[str, Any]], top: int = TOP_VALUES) -> List[Dict[str, Any]]:
    """One entry per field path found in `events`: the built-in fields in `BUILTIN_ORDER`,
    then the others, most filled first, then by name.

    An event with several leaves for a field counts once for the field and once for each
    distinct value, which is how `stats ... by` and `top` count.
    """
    total = 0
    present = Counter()  # type: Counter
    values = {}  # type: Dict[str, Counter]
    shown = {}  # type: Dict[str, Dict[str, Any]]
    kinds = {}  # type: Dict[str, set]
    for event in events:
        if not isinstance(event, dict):
            continue
        total += 1
        for name, leaves in flatten(event).items():
            present[name] += 1
            counter = values.setdefault(name, Counter())
            first = shown.setdefault(name, {})
            kinds.setdefault(name, set()).add(field_type(leaves, name))
            for text, leaf in dict((leaf_to_str(leaf), leaf) for leaf in leaves).items():
                counter[text] += 1
                first.setdefault(text, leaf)
    fields = []
    for name in _catalogue_order(present):
        best = sorted(values[name].items(), key=lambda item: (-item[1], item[0]))[:max(top, 0)]
        entries = []
        for text, count in best:
            entry = {"value": shown[name][text], "count": count}  # type: Dict[str, Any]
            if isinstance(entry["value"], str) and len(text) > MAX_VALUE_CHARS:
                entry["value"] = text[:MAX_VALUE_CHARS]
                entry["truncated"] = True
            entries.append(entry)
        fields.append({
            "name": name,
            "type": kinds[name].pop() if len(kinds[name]) == 1 else "mixed",
            "count": present[name],
            "coverage": round(present[name] / float(total), 4) if total else 0.0,
            "fill_rate": round(present[name] / float(total), 4) if total else 0.0,
            "distinct": len(values[name]),
            "top": entries,
            "builtin": name in _BUILTIN_HELP,
            "description": _BUILTIN_HELP.get(name),
        })
    return fields


class Catalogue(object):
    """The fields of one sample. `fields` is the list `build_catalogue` returned."""

    def __init__(self, index: Optional[str], fields: List[Dict[str, Any]], events: int,
                 sample: int, start: Optional[int], end: Optional[int], generated_at: float,
                 partial: bool = False, matched: Optional[int] = None):
        self.index = index
        self.matched = matched
        self.fields = fields
        self.events = events
        self.sample = sample
        self.start = start
        self.end = end
        self.generated_at = generated_at
        self.partial = partial
        self._by_name = dict((item["name"], item) for item in fields)

    def field(self, name: str) -> Optional[Dict[str, Any]]:
        return self._by_name.get(name)

    def names(self) -> List[str]:
        return [item["name"] for item in self.fields]

    def to_dict(self, top: int = TOP_VALUES, meta: bool = False) -> Dict[str, Any]:
        """The catalogue as `GET /v1/indexes/{name}/fields` returns it. `sample` is the
        number of events sampled and `sample_limit` the number asked for. Each field
        carries at most `top` values. The fields in `META_FIELDS` are left out unless
        `meta` is true. `_index` is listed like any field: it is on every sampled event,
        and its values are the indexes the sample was read from."""
        top = max(int(top), 0)
        fields = []  # type: List[Dict[str, Any]]
        for item in self.fields:
            if meta or item["name"] not in META_FIELDS:
                fields.append(dict(item, top=item["top"][:top]))
        return {"index": self.index, "sample": self.events, "sample_limit": self.sample,
                "matched": self.matched, "start": rfc3339(self.start), "end": rfc3339(self.end),
                "generated_at": rfc3339(self.generated_at), "partial": self.partial,
                "fields": fields}


def scope_key(app: Any, request: Any) -> str:
    """A short digest of the caller's data scope. Two callers get the same key only when
    the same grants (index patterns, restriction filters, masked fields) apply to both."""
    access = getattr(request, "access", None)
    if access is None:
        access = app.access.context(getattr(request, "principal", request))
    scope = getattr(access, "scope", None)
    if scope is None:
        return "unscoped"
    grants = scope.to_dict().get("grants")
    text = json.dumps(grants, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def field_hidden(access: Any, field: str) -> bool:
    """True when one of the caller's roles masks the field. Stricter than the rule for
    one index (another role may show it there). A caller of `app.query` that would name
    the field on its own account checks this first, so the lookup is skipped and not
    recorded as a query the caller was denied."""
    scope = getattr(access, "scope", None)
    globs = getattr(scope, "masked_fields", None) if scope is not None else None
    if not globs:
        return False
    from ..auth.globs import field_masked_by
    return field_masked_by(list(globs), field)


class FieldCatalogue(object):
    """Builds catalogues and keeps each for `ttl` seconds."""

    def __init__(self, ttl: float = CACHE_SECONDS, max_entries: int = MAX_CACHED):
        self.ttl = ttl
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._cache = {}  # type: Dict[Tuple[Any, ...], Tuple[float, Catalogue]]

    @staticmethod
    def _key(app: Any, request: Any, index: Optional[str], start: Any, end: Any,
             sample: int) -> Tuple[Any, ...]:
        # The bounds are kept as written: `-15m` stays one entry while the clock moves,
        # which is the staleness a short-lived cache accepts anyway.
        return (index, scope_key(app, request), str(start), str(end), sample)

    def peek(self, app: Any, request: Any, index: Optional[str] = None, start: Any = None,
             end: Any = None, sample: int = DEFAULT_SAMPLE) -> Optional[Catalogue]:
        """The cached catalogue, or None. Never reads events."""
        key = self._key(app, request, index, start, end, _sample_size(sample))
        with self._lock:
            entry = self._cache.get(key)
        if entry is None or entry[0] <= app.now():
            return None
        return entry[1]

    def lookup(self, app: Any, request: Any, index: Optional[str] = None, start: Any = None,
               end: Any = None, sample: int = DEFAULT_SAMPLE,
               refresh: bool = False) -> Tuple[Catalogue, bool]:
        """`(catalogue, cached)`. One `app.query` call when it is not cached."""
        sample = _sample_size(sample)
        term = index_term(index)
        if not refresh:
            cached = self.peek(app, request, index, start, end, sample)
            if cached is not None:
                return cached, True
        now = app.now()
        first, last = resolve_range(start, end, now)
        result = app.query(request, term, first, last, limit=sample,
                           source=getattr(request, "source", "api"))
        events = result.events or []
        matched = result.meta.get("matched")
        built = Catalogue(index, build_catalogue(events, KEPT_VALUES), len(events), sample,
                          first, last, now,
                          bool(result.meta.get("partial")),
                          matched if isinstance(matched, int) else None)
        key = self._key(app, request, index, start, end, sample)
        with self._lock:
            if len(self._cache) >= self.max_entries:
                for old in [k for k, entry in self._cache.items() if entry[0] <= now]:
                    del self._cache[old]
            while len(self._cache) >= self.max_entries:
                del self._cache[min(self._cache, key=lambda k: self._cache[k][0])]
            self._cache[key] = (now + self.ttl, built)
        return built, False

    def get(self, app: Any, request: Any, index: Optional[str] = None, start: Any = None,
            end: Any = None, sample: int = DEFAULT_SAMPLE, refresh: bool = False) -> Catalogue:
        return self.lookup(app, request, index, start, end, sample, refresh)[0]

    def invalidate(self, index: Optional[str] = None) -> None:
        """Forget what is cached for one index, or everything."""
        with self._lock:
            if index is None:
                self._cache.clear()
            else:
                for key in [k for k in self._cache if k[0] == index]:
                    del self._cache[key]


def _sample_size(sample: Any) -> int:
    if isinstance(sample, bool) or not isinstance(sample, int) or sample < 1:
        raise bad_request("`sample` must be a whole number from 1 to %d." % MAX_SAMPLE, "sample")
    return min(sample, MAX_SAMPLE)
