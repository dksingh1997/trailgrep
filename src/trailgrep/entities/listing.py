"""The entity list, from engine aggregations. No event is read.

    found = collect(run, kinds, first, last, hidden)     # one aggregation per field
    found.entities                                       # {(kind, folded value): Tally}

For every field of the table (`fields.FIELD_MAP`) that the caller may name, one query:

    <condition> | stats count() as events, min(_time) as first_seen,
                        max(_time) as last_seen by <field>, _type

The engine answers it with a `terms` aggregation over the field (the most frequent
`VALUES_PER_FIELD` values), a `terms` over the source type below it, and `min` and `max`
of the event time below that. A search text is put in front as bare words, which every
index profile can look up (`quoting.list_query`). It is run with a scan limit of one
event, which tells the query layer never to fall back to reading events: a list that
cannot be aggregated is reported as not answered instead of being read from a sample.

Every query goes through `run`, which is `app.query` bound to the caller's request, so
their indexes, their restriction filter and their masked fields apply. A masked field is
not queried at all, and a kind whose fields are all masked is not listed.

**Merging.** The same entity can be in several fields: an address is a source in one
event and a destination in another; a queried name is written to `ecs.dns.question.name`
and to the resource of the same event. Rows are merged by kind and value (in lower case
for kinds where case carries no meaning). Sources are united, the first time is the
earliest and the last the latest. Events are added up per source type, with one rule:
when two fields hold the value in one source type with the same count, the same first
time and the same last time, they are taken to be the same events and counted once. A
source writes one raw value to two fields in exactly that way. When the figures of two
fields in one source type differ, the sum may count an event twice; such an entity is
`unsure`, and `EntityService.search` counts its events again with one exact query.
"""

import concurrent.futures
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from trailgrep.core.timeutil import TimeError, parse_time

from .fields import FieldRef, address_of, entities_of_event, usable_value
from .quoting import (LIST_COLUMNS, HiddenError, fold, list_query, search_filter,
                      usable_fields)

__all__ = ["VALUES_PER_FIELD", "MAX_ROWS", "VALUES_PER_QUERY", "SAMPLE_EVENTS", "Tally",
           "Found", "collect", "sample", "run_all"]

try:
    from trailgrep.query.pushdown import NESTED_GROUP_SIZE as VALUES_PER_FIELD
except Exception:  # noqa: BLE001 - the query package belongs to someone else
    VALUES_PER_FIELD = 1000
#: Rows asked of one aggregation: (value, source type) pairs. The server caps it too.
MAX_ROWS = 10000
#: Values named in one filter when a list is read for known values only.
VALUES_PER_QUERY = 200
#: How many of the newest events are read when the engine cannot aggregate (`sample`).
SAMPLE_EVENTS = 1000

_BUGS = (TypeError, AttributeError, NameError, LookupError, AssertionError, ImportError)
Run = Callable[..., Any]
Hidden = Optional[Callable[[str], bool]]


def _epoch(text: Any) -> Optional[float]:
    if not isinstance(text, str) or not text:
        return None
    try:
        return parse_time(text).timestamp()
    except (TimeError, ValueError, OverflowError):
        return None


class Tally(object):
    """What the aggregations say about one entity."""

    __slots__ = ("kind", "spellings", "raw", "cells")

    def __init__(self, kind: str):
        self.kind = kind
        #: Each spelling the events use, with how many rows' events hold it.
        self.spellings = {}  # type: Dict[str, int]
        #: The values as the fields hold them (an address before it was normalised).
        self.raw = []  # type: List[str]
        #: (source type, field) -> [events, first time, last time, first text, last text]
        self.cells = {}  # type: Dict[Tuple[str, str], List[Any]]

    def add(self, spelling: str, raw: str, field: str, source: str, events: int,
            first: Any, last: Any) -> None:
        self.spellings[spelling] = self.spellings.get(spelling, 0) + events
        if raw not in self.raw:
            self.raw.append(raw)
        low, high = _epoch(first), _epoch(last)
        cell = self.cells.get((source, field))
        if cell is None:
            self.cells[(source, field)] = [events, low, high, first if low is not None else None,
                                           last if high is not None else None]
            return
        cell[0] += events
        if low is not None and (cell[1] is None or low < cell[1]):
            cell[1], cell[3] = low, first
        if high is not None and (cell[2] is None or high > cell[2]):
            cell[2], cell[4] = high, last

    @property
    def value(self) -> str:
        """The spelling most events use; the lower-case one when two are level."""
        return sorted(self.spellings, key=lambda text: (-self.spellings[text],
                                                        text != text.lower(), text))[0]

    @property
    def sources(self) -> List[str]:
        return sorted(set(source for source, _field in self.cells if source))

    def _per_source(self) -> Dict[str, List[Tuple[Any, Any, Any]]]:
        out = {}  # type: Dict[str, List[Tuple[Any, Any, Any]]]
        for (source, _field), cell in self.cells.items():
            figure = (cell[0], cell[1], cell[2])
            seen = out.setdefault(source, [])
            if figure not in seen:      # two fields, the same figures: the same events
                seen.append(figure)
        return out

    @property
    def events(self) -> int:
        """Events that hold the value. Exact unless `unsure`, when it is an upper bound."""
        return sum(figure[0] for figures in self._per_source().values() for figure in figures)

    @property
    def unsure(self) -> bool:
        """True when two fields hold the value in one source type with different
        figures, so that an event may have been counted twice."""
        return any(len(figures) > 1 for figures in self._per_source().values())

    def _edge(self, at: int, text: int, latest: bool) -> Optional[str]:
        best = None  # type: Optional[List[Any]]
        for cell in self.cells.values():
            if cell[at] is None:
                continue
            if best is None or (cell[at] > best[at] if latest else cell[at] < best[at]):
                best = cell
        return best[text] if best is not None else None

    @property
    def first_seen(self) -> Optional[str]:
        return self._edge(1, 3, False)

    @property
    def last_seen(self) -> Optional[str]:
        return self._edge(2, 4, True)


class Found(object):
    """The outcome of one pass over the fields."""

    def __init__(self) -> None:
        self.entities = {}  # type: Dict[Tuple[str, str], Tally]
        #: What was cut short: `{"what", "kind", "field", "limit"}` each.
        self.capped = []  # type: List[Dict[str, Any]]
        self.notes = []  # type: List[str]
        #: How many queries were run, and how many requests the engine got for them.
        self.queries = 0
        self.engine_queries = 0
        #: How many fields were asked, and how many of them the engine did not aggregate.
        self.asked = 0
        self.failed = 0
        self.reasons = []  # type: List[str]

    @property
    def unanswered(self) -> bool:
        """True when fields were asked and the engine aggregated none of them."""
        return self.asked > 0 and self.failed == self.asked


def run_all(jobs: Sequence[Callable[[], Any]], workers: int) -> List[Any]:
    """The results of `jobs`, in order. They run side by side, `workers` at a time; an
    exception a job raises is raised here."""
    if workers <= 1 or len(jobs) <= 1:
        return [job() for job in jobs]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(jobs)),
                                               thread_name_prefix="entity-list") as pool:
        return [future.result() for future in [pool.submit(job) for job in jobs]]


def _ask(run: Run, ref: FieldRef, first: int, last: int, tokens: Sequence[str],
         values: Optional[Sequence[str]]) -> Dict[str, Any]:
    """One field's rows: `{"rows": [(value, source, events, first, last)], "cut", "why",
    "queries", "engine_queries"}`. `why` says why the field could not be read at all."""
    out = {"rows": [], "cut": False, "why": None, "queries": 0, "engine_queries": 0,
           "narrowed": bool(tokens)}  # type: Dict[str, Any]
    for by_source in (True, False):
        text = list_query(ref, tokens, values, by_source)
        try:
            result = run(text, first, last, MAX_ROWS, 1)
        except _BUGS:
            raise
        except Exception as err:  # noqa: BLE001 - one field that fails is said, not fatal
            out["queries"] += 1
            out["why"] = getattr(err, "message", None) or str(err) or type(err).__name__
            continue
        meta = getattr(result, "meta", None) or {}
        out["queries"] += 1
        out["engine_queries"] += int(meta.get("engine_queries") or 0)
        if not meta.get("pushdown"):
            if meta.get("exact") and not meta.get("partial") and not meta.get("more") \
                    and int(meta.get("matched") or 0) == 0:
                return out              # no event matches: the empty list is the answer
            reasons = [str(note) for note in meta.get("notes") or []]
            out["why"] = "; ".join(reasons) or "the engine did not aggregate it"
            continue
        columns = list(getattr(result, "columns", None) or [])
        try:
            places = [columns.index(name) for name in LIST_COLUMNS]
        except ValueError:
            out["why"] = "the answer has not the columns asked for"
            continue
        rows = []
        for row in getattr(result, "rows", None) or []:
            source = row[1] if by_source else ""
            events = row[places[0]]
            if isinstance(events, bool) or not isinstance(events, (int, float)) or events <= 0:
                continue
            rows.append((row[0], source if isinstance(source, str) else "", int(events),
                         row[places[1]], row[places[2]]))
        out.update(rows=rows, why=None,
                   cut=bool(meta.get("partial")) or bool(meta.get("more")))
        return out
    return out


def collect(run: Run, kinds: Iterable[str], first: int, last: int, hidden: Hidden = None,
            tokens: Sequence[str] = (), accept: Optional[Callable[[str], bool]] = None,
            only: Optional[Dict[str, Sequence[str]]] = None, workers: int = 8,
            probe: bool = False) -> Found:
    """Aggregate every usable field of `kinds` over `[first, last)` and merge the rows.

    tokens: narrow to events that hold these words (see `list_query`); `accept` then
        keeps the values that hold them. When the engine cannot aggregate the narrowed
        form, the field is read without it and `accept` alone decides.
    accept: a test over a value; values that fail it are left out.
    only: per kind, the exact values to read; fields are then asked for those values
        and nothing else. A kind that is not in it is not read.
    probe: ask the first field only, to learn whether the engine aggregates for this
        caller at all (`Found.unanswered`).
    """
    found = Found()
    plan = []  # type: List[Tuple[str, FieldRef, Optional[Sequence[str]]]]
    for kind in kinds:
        if only is not None and not only.get(kind):
            continue
        try:
            refs = usable_fields(kind, hidden)
        except HiddenError:
            continue                    # every field is masked: the kind is not listed
        chunks = [None]  # type: List[Optional[Sequence[str]]]
        if only is not None:
            wanted = list(only[kind])
            chunks = [wanted[at:at + VALUES_PER_QUERY]
                      for at in range(0, len(wanted), VALUES_PER_QUERY)]
        for ref in refs:
            for chunk in chunks:
                plan.append((kind, ref, chunk))

    def job(kind: str, ref: FieldRef, chunk: Optional[Sequence[str]]) -> Callable[[], Any]:
        def work() -> Dict[str, Any]:
            answer = _ask(run, ref, first, last, tokens, chunk)
            if answer["why"] is not None and tokens:
                again = _ask(run, ref, first, last, (), chunk)
                again["queries"] += answer["queries"]
                again["engine_queries"] += answer["engine_queries"]
                again["narrowed"] = False
                answer = again
            return answer
        return work

    if probe:
        plan = plan[:1]
    answers = run_all([job(*item) for item in plan], workers)
    for (kind, ref, _chunk), answer in zip(plan, answers):
        found.queries += answer["queries"]
        found.engine_queries += answer["engine_queries"]
        found.asked += 1
        if answer["why"] is not None:
            found.failed += 1
            if answer["why"] not in found.reasons:
                found.reasons.append(answer["why"])
            found.capped.append({"what": "field", "kind": kind, "field": ref.field,
                                 "limit": 0})
            found.notes.append("The values of %s could not be listed (%s), so entities "
                               "seen only there are missing." % (ref.field, answer["why"]))
            continue
        if answer["cut"]:
            entry = {"what": "values", "kind": kind, "field": ref.field,
                     "limit": VALUES_PER_FIELD}
            if entry not in found.capped:
                found.capped.append(entry)
                found.notes.append(
                    "%s holds more values in this time range than the %s most frequent "
                    "ones the list reads%s. An entity seen less often than those is "
                    "missing, and a listed entity may lack the events it has in that "
                    "field. %s or shorten the time range to see the rest."
                    % (ref.field, format(VALUES_PER_FIELD, ","),
                       " for this search text" if answer["narrowed"] else
                       " (the search text could not be applied by the engine here)"
                       if tokens else "",
                       "Type a longer search text" if tokens else "Type a search text"))
        for value, source, events, low, high in answer["rows"]:
            if not usable_value(value):
                continue
            address = address_of(value)
            if kind in ("domain", "host") and address is not None:
                continue                # an address: it is listed under `ip`, not here
            name = address if kind == "ip" and address is not None else value
            if accept is not None and not accept(name):
                continue
            key = (kind, fold(kind, name))
            tally = found.entities.get(key)
            if tally is None:
                tally = found.entities[key] = Tally(kind)
            tally.add(name, value, ref.field, source, events, low, high)
    return found


def sample(run: Run, kinds: Sequence[str], first: int, last: int, hidden: Hidden = None,
           tokens: Sequence[str] = (), accept: Optional[Callable[[str], bool]] = None,
           since: Optional[float] = None) -> Tuple[Found, int, bool, Dict[Tuple[str, str], int]]:
    """The list when the engine cannot aggregate for this caller: read the newest
    `SAMPLE_EVENTS` events that hold an entity and count in memory. One query.

    That is the case for a caller whose role masks fields: the server computes what
    such a caller may see of a normalised field event by event (`trailgrep.server.derived`),
    which no aggregation can do. Returns `(found, events read, whether the range holds
    more, events since `since` per entity)`.
    """
    found = Found()
    recent = {}  # type: Dict[Tuple[str, str], int]
    result = run(search_filter(kinds, tokens, hidden), first, last, SAMPLE_EVENTS)
    meta = getattr(result, "meta", None) or {}
    found.queries, found.engine_queries = 1, int(meta.get("engine_queries") or 0)
    events = getattr(result, "events", None) or []
    # Only the fields the caller may name are read from an event, as in a query.
    table = {kind: usable_fields(kind, hidden) for kind in kinds}
    for event in events:
        stamp = event.get("_time") if isinstance(event.get("_time"), str) else None
        when = _epoch(stamp)
        source = event.get("_type") if isinstance(event.get("_type"), str) else ""
        for entity in entities_of_event(event, kinds, table):
            if accept is not None and not accept(entity.value):
                continue
            key = (entity.kind, fold(entity.kind, entity.value))
            tally = found.entities.get(key)
            if tally is None:
                tally = found.entities[key] = Tally(entity.kind)
            tally.add(entity.value, entity.value, "", source, 1, stamp, stamp)
            if since is None or (when is not None and when >= since):
                recent[key] = recent.get(key, 0) + 1
    matched = meta.get("matched")
    more = bool(meta.get("partial")) or bool(meta.get("more")) or (
        isinstance(matched, int) and not isinstance(matched, bool) and matched > len(events))
    return found, len(events), more, recent
