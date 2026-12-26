"""Stream a query's result as CSV or JSON lines: `POST /v1/query/export`.

    found = export(app, request, text, start, end, "csv", cap)
    found.content_type, found.extension, found.chunks, found.more, found.note

`chunks` yields bytes, one chunk per page. The first page is read before `export`
returns, so a query that does not parse or may not run fails as a normal error response
and not halfway through a download.

Is the file cut? `more` answers before the first byte is sent, from what the query said
(`meta.more`, `meta.matched`), not from counting rows: True when rows that match are not
in the file (the row cap, the most events one query may return, or a scan limit), False
when the file holds them all, and None when that cannot be known yet: a paged read whose
filter the engine cannot count on its own has more than one page, and only the last page
tells. Then the file is complete exactly when it holds fewer rows than the cap. `note`
says the same in a sentence, and is None when nothing is cut.

Paging. A query that is only a filter is read newest first, a page at a time, by moving
the end of the time range back. Bounds are whole seconds, so the oldest second of a full
page is held back and read again with the next page; no event is skipped or sent twice.
(If more matching events share one second than one query may return, the rest of that
second is lost.) A page is never larger than the server's `query_max_limit`.
Any other query (stages, `let`, subqueries) cannot be cut into time ranges and runs once;
when it returns events, the server's `query_max_limit` bounds them as for any query.

Row cap. At most `max_rows` rows are sent, whatever the query matches.

CSV. A table keeps its columns. For events the columns are `fields` when given, else
every field path found in the first page: `_time`, `_index` (the index the event was
read from) and `_type`, then the others by name. Each cell is the field's
leaf: one value as text, several as a JSON array. Text that a spreadsheet would run as a
formula (it starts with `=`, `+`, `-` or `@` and is not a number) gets a leading `'`,
unless `raw_cells` is set.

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

__all__ = ["export", "can_slice", "Export", "FORMATS", "PAGE", "MAX_PAGE"]

#: What `export` returns; see the module docstring.
Export = collections.namedtuple("Export", ["content_type", "extension", "chunks", "more", "note"])

FORMATS = {"csv": ("text/csv; charset=utf-8", "csv"),
           "jsonl": ("application/x-ndjson", "jsonl"),
           "ndjson": ("application/x-ndjson", "jsonl")}
PAGE = 5000
MAX_PAGE = 10000
_FIRST_COLUMNS = ("_time", "_index", "_type")   # as `fields.BUILTIN_ORDER` starts
_FORMULA_START = "=+-@\t\r"


def can_slice(parsed: Any, text: str) -> bool:
    """True when the query is a plain filter, so its events can be read range by range."""
    return not parsed.stages and not parsed.lets and "{{" not in text


def _epoch(event: Dict[str, Any]) -> Optional[float]:
    try:
        return parse_rfc3339(str(event.get("_time"))).timestamp()
    except (TimeError, ValueError):
        return None


def _largest_page(app: Any) -> int:
    """The most events one `app.query` call returns to this caller."""
    try:
        allowed = int((getattr(app, "config", None) or {}).get("query_max_limit", MAX_PAGE))
    except (TypeError, ValueError):
        allowed = MAX_PAGE
    return max(1, min(MAX_PAGE, allowed))


def _pages(app: Any, request: Any, text: str, start: Optional[int], end: Optional[int],
           max_rows: int, first: Any, page: int) -> Iterator[List[Dict[str, Any]]]:
    """Pages of events, newest first, until `max_rows` or the start of the range.
    `first` is the already-read first page (a `Result` asked for with `limit=page`)."""
    sent = 0
    largest = _largest_page(app)
    result = first
    source = getattr(request, "source", "api")
    while True:
        events = result.events or []
        resume = None  # type: Optional[int]
        if len(events) >= page:
            oldest = _epoch(events[-1])
            if oldest is not None:
                second = int(oldest // 1)
                kept = [event for event in events if (_epoch(event) or 0) >= second + 1]
                if kept:
                    events, resume = kept, second + 1
                elif page < largest:
                    page = min(page * 10, largest)  # one second fills the page: read more
                    result = app.query(request, text, start, end, limit=page, source=source)
                    continue
                else:
                    resume = second
        events = events[:max_rows - sent]
        if events:
            sent += len(events)
            yield events
        if resume is None or sent >= max_rows or (start is not None and resume <= start):
            return
        end = resume
        result = app.query(request, text, start, end, limit=page, source=source)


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


def _csv(rows: Sequence[Sequence[str]]) -> bytes:
    out = io.StringIO()
    csv.writer(out, lineterminator="\r\n").writerows(rows)
    return out.getvalue().encode("utf-8")


def _event_columns(events: Sequence[Dict[str, Any]]) -> List[str]:
    names = set()
    for event in events:
        names.update(flatten(event))
    front = [name for name in _FIRST_COLUMNS if name in names]
    return front + sorted(names - set(front))


def _jsonl(records: Sequence[Any]) -> bytes:
    return b"".join(json.dumps(record, separators=(",", ":"), ensure_ascii=False,
                               default=str).encode("utf-8") + b"\n" for record in records)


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
    if not meta.get("more"):
        return got > max_rows            # every matching event is in this page
    if got >= max_rows:
        return True                      # the row cap is reached and more match
    if meta.get("partial") and got < page:
        return True                      # a scan limit stopped the read; paging stops with it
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
                    yield _csv([columns])
                for offset in range(0, len(rows), page):
                    part = rows[offset:offset + page]
                    if as_csv:
                        yield _csv([[_cell(value, guard) for value in row] for row in part])
                    else:
                        yield _jsonl([dict(zip(columns, row)) for row in part])
            return Export(content_type, extension, table(), more, note)
        every = result.events or []
        whole = every[:max_rows]
        more = bool(meta.get("more")) or len(every) > max_rows
        pages = iter([whole[offset:offset + page] for offset in range(0, len(whole), page)])
        sample = whole[:page]
        rows_sent = len(whole)
    else:
        page = max(1, min(int(page), _largest_page(app)))
        first = app.query(request, text, start, end, limit=page, source=source)
        pages = _pages(app, request, text, start, end, max_rows, first, page)
        sample = first.events or []
        more = _paged_verdict(first, max_rows, page)
        rows_sent = min(len(sample), max_rows) if (first.meta or {}).get("partial") else max_rows
    note = None
    if more:
        note = _cut_note(rows_sent)
    elif more is None:
        note = ("The file holds at most %d events. If it has that many, more may match; "
                "narrow the time range or add a filter." % max_rows)

    header = list(fields) if fields else _event_columns(sample)

    def events() -> Iterator[bytes]:
        if as_csv:
            yield _csv([header])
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
    return Export(content_type, extension, events(), more, note)


def _leaf(values: Any) -> Any:
    """A flattened field for JSON: its one value, or the list when it has several."""
    if isinstance(values, (list, tuple)) and len(values) == 1:
        return values[0]
    return values
