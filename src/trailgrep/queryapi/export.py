"""Stream a query's result as CSV or JSON lines: `POST /v1/query/export`.

    found = export(app, request, text, start, end, "csv", cap)
    found.content_type, found.extension, found.chunks, found.more, found.note

`chunks` yields bytes, one chunk per page. The first page is read before `export`
returns, so a query that does not parse or may not run fails as a normal error response
and not halfway through a download.

Is the file cut? `more` answers before the first byte is sent, from what the query said
(`meta.more`, `meta.matched`), not from counting rows: True when rows that match are not
in the file (the row cap, the most events one query may return, or a read that stopped
early, as at a scan limit), False when the file holds them all, and None when that cannot
be known yet: a paged read whose filter the engine cannot count on its own has more than
one page, and only the last page tells. Then the file is complete exactly when it holds
fewer rows than the cap. `note` says the same in a sentence, and is None when nothing is
cut.

Paging. A query that is only a filter is read newest first, a page at a time, by moving
the end of the time range back. Bounds are whole seconds, so the oldest second of a full
page is held back and read again with the next page; no event is skipped or sent twice.
When one second holds more matching events than one query may return, the time range
cannot be moved inside it: the next page then goes on after the last event of this one
(the `cursor` of the result, see `trailgrep.query.Result`), and the pages after it move
the time range again. A page is never larger than the server's `query_max_limit`. Each
page is one query, so the scan limit (`max_scan`, else the server's default) holds for
each page and not for the file.
Any other query (stages, `let`, subqueries) cannot be cut into time ranges and runs once;
when it returns events, the server's `query_max_limit` bounds them as for any query.

A file never ends short without saying so. What the headers say is sent before the
first byte and cannot be taken back: `more`, and in `note` either how many rows the file
holds or that the query stopped before it had read every matching event. So when a
later page cannot be read in full, and the headers did not say that the query stopped
early, `chunks` raises `Cut` after the rows it has. Two things do that: a read that
stopped at a scan limit, and a second too full to page through for a caller whose query
is put together in memory (roles that restrict the indexes read in different ways,
masked fields with a free-text term, a deletion that is pending). The server then ends
the download without finishing it, which an HTTP client reports as a failed transfer,
and the reason is in the server's log. A file that ends as it should holds what the
headers said.

Row cap. At most `max_rows` rows are sent, whatever the query matches.

CSV. A table keeps its columns. For events the columns are `fields` when given, else
every field path found in the first page: `_time`, `_index` (the index the event was
read from) and `_type`, then the others by name. Each cell is the field's
leaf: one value as text, several as a JSON array. Text that a spreadsheet would run as a
formula (it starts with `=`, `+`, `-` or `@` and is not a number) gets a leading `'`,
unless `raw_cells` is set. The heading row is guarded as the cells are (`_heading`): a
field name is whatever the sender of an event wrote as a key.

JSON lines. One event or one table row (an object keyed by column) per line. With
`fields`, each event is cut down to those field paths.
"""

import collections
import csv
import io
import json
from typing import Any, Dict, Iterator, List, Optional, Sequence

from ..core.flatten import flatten, leaf_to_str
from ..core.timeutil import TimeError, parse_rfc3339
from .errors import bad_request
from .timerange import rfc3339

__all__ = ["export", "can_slice", "Export", "Cut", "FORMATS", "PAGE", "MAX_PAGE"]

#: What `export` returns; see the module docstring.
class Export(collections.namedtuple("Export", ["content_type", "extension", "chunks", "more",
                                               "note"])):
    """What `export` returns. `partial` is true when the rows of the file are made from
    part of the events that match, because a read stopped early: a table is then built
    from those events only. That differs from a file that holds the first rows of the
    whole answer, which `more` alone says. It is an attribute and not a sixth field, so
    code that unpacks the five fields is unchanged."""

    partial = False


def _made(partial: Any, *fields: Any) -> Export:
    found = Export(*fields)
    found.partial = bool(partial)
    return found

FORMATS = {"csv": ("text/csv; charset=utf-8", "csv"),
           "jsonl": ("application/x-ndjson", "jsonl"),
           "ndjson": ("application/x-ndjson", "jsonl")}
PAGE = 5000
MAX_PAGE = 10000
_FIRST_COLUMNS = ("_time", "_index", "_type")   # as `fields.BUILTIN_ORDER` starts
_FORMULA_START = "=+-@\t\r"


class Cut(Exception):
    """Raised by `Export.chunks` while the file is being sent: rows that match cannot be
    read, and the headers did not say that the query stopped early. See the module
    docstring."""


def can_slice(parsed: Any, text: str) -> bool:
    """True when the query is a plain filter, so its events can be read range by range."""
    return not parsed.stages and not parsed.lets and "{{" not in text


def _epoch(event: Dict[str, Any]) -> Optional[float]:
    try:
        return parse_rfc3339(str(event.get("_time"))).timestamp()
    except (TimeError, ValueError):
        return None


def _options(request: Any, max_scan: Any) -> Dict[str, Any]:
    """What each page of a paged export is asked for with: who asks, and the scan limit
    of the request when it names one. That limit is one query's, so it holds for each
    page and not for the file."""
    options = {"source": getattr(request, "source", "api")}  # type: Dict[str, Any]
    if max_scan is not None:
        options["max_scan"] = max_scan
    return options


def _largest_page(app: Any) -> int:
    """The most events one `app.query` call returns to this caller."""
    try:
        allowed = int((getattr(app, "config", None) or {}).get("query_max_limit", MAX_PAGE))
    except (TypeError, ValueError):
        allowed = MAX_PAGE
    return max(1, min(MAX_PAGE, allowed))


def _pages(app: Any, request: Any, text: str, start: Optional[int], end: Optional[int],
           max_rows: int, first: Any, page: int, stopped_said: bool = False,
           options: Optional[Dict[str, Any]] = None) -> Iterator[List[Dict[str, Any]]]:
    """Pages of events, newest first, until `max_rows` or the start of the range.
    `first` is the already-read first page (a `Result` asked for with `limit=page`).
    `stopped_said`: the headers say that the query stopped before it had read every
    matching event, so a page that cannot be read in full simply ends the file. Without
    it such a page raises `Cut`, after the rows that were found. `options` is what every
    page is asked for with, besides its range and size (see `_options`)."""
    sent = 0
    largest = _largest_page(app)
    result = first
    options = dict(options) if options is not None else _options(request, None)
    while True:
        events = result.events or []
        resume = None  # type: Optional[int]   # where the time range of the next page ends
        after = None  # type: Any              # or the event the next page goes on after
        stuck = None  # type: Optional[str]    # why there is neither
        if len(events) >= page:
            oldest = _epoch(events[-1])
            second = None if oldest is None else int(oldest // 1)
            kept = [] if second is None else [
                event for event in events if (_epoch(event) or 0) >= second + 1]
            if kept:
                events, resume = kept, second + 1
            elif second is not None and page < largest:
                page = min(page * 10, largest)  # one second fills the page: read more
                result = app.query(request, text, start, end, limit=page, **options)
                continue
            else:
                # One second fills the largest page (or its events have no time to move
                # the range by): the rest of it is read after the last event of this page.
                after = getattr(result, "cursor", None)
                if after is None and second is None:
                    stuck = ("The events of a full page have no time to read on from, so "
                             "the export stopped after %d rows. Add a filter.")
                elif after is None:
                    stuck = ("More than %d matching events share the second %s and this "
                             "query cannot be read on from an event inside it, so the "
                             "export stopped after %%d rows. Add a filter so that fewer "
                             "events of that second match, or name one index "
                             "(_index=<name>) if your roles restrict the indexes it reads "
                             "in different ways." % (len(events), rfc3339(second)))
        events = events[:max_rows - sent]
        if events:
            sent += len(events)
            yield events
        if sent >= max_rows:
            return
        if (result.meta or {}).get("partial") and not stopped_said:
            notes = (result.meta or {}).get("notes") or []
            raise Cut("A page of the export stopped before it had read every matching "
                      "event, after %d rows%s" % (sent, ": " + str(notes[-1]) if notes else "."))
        if stuck is not None:
            if stopped_said:
                return
            raise Cut(stuck % sent)
        if after is not None:
            result = app.query(request, text, start, end, limit=page, after=after,
                               **options)
            continue
        if resume is None or (start is not None and resume <= start):
            return
        end = resume
        result = app.query(request, text, start, end, limit=page, **options)


def _cell(value: Any, guard: bool) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return leaf_to_str(value)
    if isinstance(value, (list, tuple, dict)):
        if isinstance(value, (list, tuple)) and len(value) == 1 and not isinstance(
                value[0], (list, tuple, dict)):
            return _cell(value[0], guard)
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    text = str(value)
    if guard and len(text) > 1 and text[0] in _FORMULA_START and not _is_number(text):
        return "'" + text
    return text


def _is_number(text: str) -> bool:
    try:
        float(text)
    except ValueError:
        return False
    return True


def _heading(names: Sequence[Any], guard: bool) -> List[str]:
    """The heading row. A name is guarded as a cell is: a field name is whatever the
    sender of an event wrote as a key, and a column name whatever a query calls it, so
    the first row can hold a formula as any other row can."""
    return [_cell(str(name), guard) for name in names]


def _csv(rows: Sequence[Sequence[str]]) -> bytes:
    out = io.StringIO()
    csv.writer(out, lineterminator="\r\n").writerows(rows)
    # A stored event may hold half of a surrogate pair, which UTF-8 cannot hold: it is
    # written as its escape (`\\ud83d`), so that the export cannot break off on it.
    return out.getvalue().encode("utf-8", "backslashreplace")


def _event_columns(events: Sequence[Dict[str, Any]]) -> List[str]:
    names = set()
    for event in events:
        names.update(flatten(event))
    front = [name for name in _FIRST_COLUMNS if name in names]
    return front + sorted(names - set(front))


def _jsonl(records: Sequence[Any]) -> bytes:
    return b"".join(json.dumps(record, separators=(",", ":"), ensure_ascii=False,
                               default=str).encode("utf-8", "backslashreplace") + b"\n"
                    for record in records)


STOPPED_NOTE = ("The query stopped before it had read every matching event%s; narrow the "
                "time range or add a filter.")


def _cut_note(rows: int, what: str = "events") -> str:
    if not rows:
        return STOPPED_NOTE % ""
    return ("Only the first %d %s are in the file; narrow the time range or add a filter."
            % (rows, what))


def _paged_verdict(first: Any, max_rows: int, page: int) -> Optional[bool]:
    """Will a paged export be cut? From the first page alone; None when it cannot say."""
    meta = first.meta or {}
    got = len(first.events or [])
    if meta.get("partial"):
        return True                      # a read stopped early: events that match are missing
    if not meta.get("more"):
        return got > max_rows            # every matching event is in this page
    if got >= max_rows:
        return True                      # the row cap is reached and more match
    matched = meta.get("matched")
    if meta.get("exact") and isinstance(matched, int) and not isinstance(matched, bool):
        return matched > max_rows        # the engine's own count of the range
    return None


def export(app: Any, request: Any, text: str, start: Optional[int], end: Optional[int],
           fmt: str, max_rows: int, fields: Optional[Sequence[str]] = None,
           raw_cells: bool = False, page: int = PAGE, max_scan: Any = None) -> Export:
    """An `Export`: content type, file extension, chunks, `more` and `note`. See the
    module docstring."""
    from ..query import parse
    if fmt not in FORMATS:
        raise bad_request("`format` must be csv or jsonl.", "format")
    content_type, extension = FORMATS[fmt]
    as_csv = extension == "csv"
    guard = not raw_cells
    parsed = parse(text)
    source = getattr(request, "source", "api")

    if not can_slice(parsed, text):
        result = app.query(request, text, start, end, limit=max_rows, max_scan=max_scan,
                           source=source)
        meta = result.meta or {}
        if result.columns is not None:
            columns = list(result.columns)
            every = result.rows or []
            rows = every[:max_rows]
            more, note = False, None  # type: Any, Optional[str]
            if len(every) > max_rows:
                more, note = True, _cut_note(len(rows), "rows")
            elif meta.get("more") or meta.get("partial"):
                more, note = True, STOPPED_NOTE % ", so the table is built from part of them"

            def table() -> Iterator[bytes]:
                if as_csv:
                    yield _csv([_heading(columns, guard)])
                for offset in range(0, len(rows), page):
                    part = rows[offset:offset + page]
                    if as_csv:
                        yield _csv([[_cell(value, guard) for value in row] for row in part])
                    else:
                        yield _jsonl([dict(zip(columns, row)) for row in part])
            # A table of a query that stopped early is built from the events it read.
            return _made(meta.get("more") or meta.get("partial"),
                         content_type, extension, table(), more, note)
        every = result.events or []
        whole = every[:max_rows]
        more = bool(meta.get("more")) or len(every) > max_rows
        stopped = bool(meta.get("partial"))
        pages = iter([whole[offset:offset + page] for offset in range(0, len(whole), page)])
        sample = whole[:page]
        rows_sent = len(whole)
    else:
        page = max(1, min(int(page), _largest_page(app)))
        options = _options(request, max_scan)
        first = app.query(request, text, start, end, limit=page, **options)
        sample = first.events or []
        more = _paged_verdict(first, max_rows, page)
        stopped = bool((first.meta or {}).get("partial"))
        pages = _pages(app, request, text, start, end, max_rows, first, page,
                       stopped_said=stopped, options=options)
        rows_sent = max_rows
        if stopped:
            # A read that stopped early. A short page ends the file. After a full one
            # the pages go on, and how many rows the file will hold is not known yet.
            short = len(sample) < page or len(sample) >= max_rows
            rows_sent = min(len(sample), max_rows) if short else 0
            # As many events as the file may hold are its newest ones all the same.
            stopped = len(sample) < max_rows
    note = None
    if more:
        note = _cut_note(rows_sent)
    elif more is None:
        note = ("The file holds at most %d events. If it has that many, more may match; "
                "narrow the time range or add a filter." % max_rows)

    header = list(fields) if fields else _event_columns(sample)

    def events() -> Iterator[bytes]:
        if as_csv:
            yield _csv([_heading(header, guard)])
        for part in pages:
            if not as_csv and not fields:
                yield _jsonl(part)
                continue
            flat = [flatten(event) for event in part]
            if as_csv:
                yield _csv([[_cell(found.get(name), guard) for name in header]
                            for found in flat])
            else:
                yield _jsonl([dict((name, _leaf(found[name])) for name in header
                                   if name in found) for found in flat])
    return _made(stopped, content_type, extension, events(), more, note)


def _leaf(values: Any) -> Any:
    """A flattened field for JSON: its one value, or the list when it has several."""
    if isinstance(values, (list, tuple)) and len(values) == 1:
        return values[0]
    return values
