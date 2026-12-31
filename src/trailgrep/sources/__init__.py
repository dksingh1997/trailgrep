"""Registry of source types (for example `aws:cloudtrail`).

A source type says how one kind of log is recognized, parsed, timestamped and normalized.
The ingest pipeline looks sources up here; each source lives in its own module in this
package and registers itself on import.
"""

from __future__ import annotations

import importlib
import pkgutil
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

LineParser = Callable[[str], Optional[Dict[str, Any]]]

CATEGORIES = ("cloud", "identity", "code", "endpoint", "network", "saas", "custom")
CONNECTIONS = ("s3", "pull", "push")


@dataclass(frozen=True)
class SourceType:
    """Definition of one log source.

    id: `vendor:kind`, lowercase, for example `aws:cloudtrail`. Stored in `_type`.
    connection: how logs arrive: `s3` (files land in object storage), `pull` (Trailgrep
        polls the vendor API) or `push` (the vendor posts to a Trailgrep receiver).
    default_format: `jsonl`, `json_array`, `json_concat`, `cloudtrail`, `csv`, `text`,
        `parquet` or `auto`.
    key_regex: unanchored regex an object key must match, or None.
    timestamp_paths: field paths tried in order to find the event time.
    normalize: maps a source event to the `ecs` object (see docs/spec/event-model.md,
        section 4). Must not raise on odd input; return what it can.
    setup: Markdown steps a user follows to connect this source.
    samples: a few representative raw events, used by tests and the UI preview. For a
        line-oriented source a sample is `{"message": "<line>"}`, as the text reader
        yields it; for a source with `unwrap` it is one element of the wrapped array.
    parse_line: for line-oriented formats, turns one text line into named fields.
        Returns None for a line that holds no event (a header, a comment, a blank line)
        and a best-effort event, at least `{"message": line}`, for a line it cannot
        split. Never raises.
    line_parser: for formats where a line can only be read with an earlier line of the
        same file (the `#fields` header of Zeek logs, the header line of AWS flow
        logs). A factory called once per object; it returns a function with the
        signature of `parse_line` that remembers what it has seen. Used in place of
        `parse_line` when both are set.
    unwrap: top-level keys whose array value holds the real events, for example
        `("Records", "records")`. Each element becomes one record. The wrapper's other
        fields are copied onto every element that does not have them.
    files_instead: for a source type that is read from the vendor's API while the
        files the same vendor writes to a bucket hold other records: the id of the
        source type those files are. A bucket connection is then refused for this
        type and pointed at that one. See `reads_files`.

    `source_records` applies `unwrap`, then the line parser, to the records of one object.
    """

    id: str
    title: str
    category: str
    connection: Tuple[str, ...]
    default_format: str = "jsonl"
    default_compression: str = "auto"
    key_regex: Optional[str] = None
    timestamp_paths: Tuple[str, ...] = ()
    normalize: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None
    setup: str = ""
    samples: Tuple[Dict[str, Any], ...] = field(default_factory=tuple)
    parse_line: Optional[LineParser] = None
    line_parser: Optional[Callable[[], LineParser]] = None
    unwrap: Tuple[str, ...] = ()
    files_instead: Optional[str] = None


#: Formats in which every record of a file is one JSON document, which is also what an
#: API collector hands on for every record it was given.
JSON_RECORD_FORMATS = ("jsonl", "json_concat", "json_array")


def reads_files(source: SourceType) -> bool:
    """Whether a bucket, or a folder, of files can be connected as this source type.

    Yes for a source type that says so (`s3` in `connection`). Also yes for one that
    Trailgrep pulls from an API as JSON records: its collector hands the vendor's
    records on unchanged, one JSON document each, so a file with one such record on a
    line (gzipped or not) is the same input to the same reader, the same timestamp
    paths and the same normalisation. That is what a collector writes that polls the
    API in Trailgrep's place.

    No for a source type that is only pushed (nothing pulls its records, so nothing
    writes them to files), for one whose records are not JSON documents or need a line
    parser, and for one that names the type its vendor's files are (`files_instead`).
    """
    if "s3" in source.connection:
        return True
    return ("pull" in source.connection and source.files_instead is None
            and source.default_format in JSON_RECORD_FORMATS
            and source.parse_line is None and source.line_parser is None
            and not source.unwrap)


_REGISTRY: Dict[str, SourceType] = {}
_loaded = False
#: The thread that imports the built-in sources at this moment, if one does.
_loading: Optional[int] = None


def register(source: SourceType) -> SourceType:
    """Add a source type. Raises ValueError on a duplicate id or a bad category."""
    if source.category not in CATEGORIES:
        raise ValueError("unknown category %r for %s" % (source.category, source.id))
    for kind in source.connection:
        if kind not in CONNECTIONS:
            raise ValueError("unknown connection %r for %s" % (kind, source.id))
    if source.id in _REGISTRY and _REGISTRY[source.id] is not source:
        raise ValueError("source %s is already registered" % source.id)
    _REGISTRY[source.id] = source
    return source


def load_builtin() -> None:
    """Import every module in this package so built-in sources register themselves.

    The registry counts as loaded only once every module is imported. It used to count
    as loaded before the first import, so a second thread that asked for a source type
    while the first was still importing was told that there is none: a server that
    starts its connections together compiled their pipelines without a source type,
    and stored events without their own time, normalised fields or parsed lines until
    it was started again. A thread that comes meanwhile imports the modules as well:
    the import system lets it wait for a module another thread is in the middle of.
    A module of this package that asks while it is itself being imported is answered
    from what is registered so far, as before."""
    global _loaded, _loading
    me = threading.get_ident()
    if _loaded or _loading == me:
        return
    first = _loading is None
    if first:
        _loading = me
    try:
        for module in pkgutil.iter_modules(__path__):
            if not module.name.startswith("_"):
                importlib.import_module("%s.%s" % (__name__, module.name))
        _loaded = True
    finally:
        if first:
            _loading = None


def get_source(source_id: str) -> Optional[SourceType]:
    """Return the source type, or None when the id is unknown."""
    load_builtin()
    return _REGISTRY.get(source_id)


def list_sources() -> List[SourceType]:
    load_builtin()
    return sorted(_REGISTRY.values(), key=lambda s: s.id)


def _unwrapped(record: Dict[str, Any], keys: Tuple[str, ...]) -> Iterator[Dict[str, Any]]:
    """Yield the elements of the first `keys` array in `record`, or the record itself."""
    for key in keys:
        items = record.get(key)
        if type(items) is not list:
            continue
        shared = {name: value for name, value in record.items() if name != key}
        for item in items:
            if type(item) is not dict:
                continue  # an array of events holds objects; anything else is not one
            for name, value in shared.items():
                item.setdefault(name, value)
            yield item
        return
    yield record


def source_records(source: Optional[SourceType],
                   records: Iterable[Dict[str, Any]]) -> Iterator[Dict[str, Any]]:
    """Apply a source type's `unwrap` and line parser to the records of one object.

    records: what the format reader yields for one object, in order. Call this once per
        object, so that a `line_parser` starts without state from another file.

    A record with a string `message` is handed to the line parser. The fields it returns
    take the place of `message`; the record's other fields stay, which keeps the log
    group and stream of an unwrapped CloudWatch event. When the parser returns None, a
    record that was only a line is dropped (it was a header or a comment) and any other
    record is kept as it is. With no source, or a source without hooks, records pass
    through untouched.
    """
    if source is None:
        return iter(records)
    parse = source.line_parser() if source.line_parser is not None else source.parse_line
    if parse is None and not source.unwrap:
        return iter(records)
    return _apply_hooks(records, source.unwrap, parse)


def _apply_hooks(records: Iterable[Dict[str, Any]], unwrap: Tuple[str, ...],
                 parse: Optional[LineParser]) -> Iterator[Dict[str, Any]]:
    for record in records:
        for item in (_unwrapped(record, unwrap) if unwrap else (record,)):
            if parse is None:
                yield item
                continue
            line = item.get("message")
            if type(line) is not str:
                yield item
                continue
            try:
                parsed = parse(line)
            except Exception:  # noqa: BLE001 - by contract a line parser must not raise
                parsed = {"message": line}
            if type(parsed) is not dict or not parsed:
                if len(item) > 1:
                    yield item
                continue
            if len(item) > 1:
                merged = {name: value for name, value in item.items() if name != "message"}
                merged.update(parsed)
                parsed = merged
            yield parsed
