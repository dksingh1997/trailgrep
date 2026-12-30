"""Turn one stored object into finished events. See docs/spec/event-model.md, section 1.

For every record of the object: rename source keys that start with `_`, run the rule's
transform steps, find the event time, then add the reserved fields `_time`, `_type`,
`_id`, `_file`, `_ingest_time` and `_all`, and `_long` when a field holds a string of 255
bytes or more (see `trailgrep.core.long_value_paths`).

Three things are counted on the way that make an event searchable and still wrong, so
that the health of a connection can say so (`ObjectStats`): an event whose time is a
fallback, an event of a source type with a normalisation that came out without `ecs`,
and an event of a JSON source type that still carries its JSON document as text inside
one field, the way a log forwarder wraps a line (`{"log": "{...}"}`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, Union

from trailgrep.core import (
    UTC,
    event_id,
    jsondepth,
    jsonnumber,
    long_value_paths,
    parse_time,
    rename_reserved,
    to_rfc3339,
)
from trailgrep.core.flatten import all_values_and_long
from trailgrep.objstore import InvalidKey, ObjectChanged, ObjectInfo, ObjectStore, open_listed
from trailgrep.sources import get_source

from .formats import COMPRESSIONS, FORMATS, FormatError, ParseStats, read_records
from .transforms import (TIME_FIELD, Step, TextMask, apply_steps, compile_steps,
                         make_time_extractor)

#: Formats in which every record of a file is a JSON object.
JSON_FORMATS = ("jsonl", "json_array", "json_concat", "cloudtrail")
#: The top-level fields a log forwarder puts a line of text in. An event of a JSON source
#: type in which one of them still holds a whole JSON object as text arrived wrapped.
WRAPPER_FIELDS = ("log", "message", "msg", "event", "data", "payload", "body", "record",
                  "raw", "line", "text", "json")
#: Wrapped events of one object that are confirmed by parsing the text. After that many
#: the first and last character decide, so a feed that is wrapped throughout is not
#: parsed twice.
WRAPPED_CONFIRMED = 100
#: Field names shown as the example of a problem, at most.
EXAMPLE_FIELDS = 6
# A field name that may be shown: short and plain. A key can itself be data (an address,
# an id, a token), and a name that does not look like a field name is left out.
_SAFE_FIELD = re.compile(r"\A[@A-Za-z][A-Za-z0-9_.-]{0,23}\Z")

#: One refused record as `ObjectStats.rejects` holds it:
#: `(code, format, line, offset, text, text status, truncated)`. Plain values, so that it
#: can be sent from a worker process. See `ParseStats.on_reject` and `TextMask.keep`.
Reject = Tuple[str, Optional[str], Optional[int], Optional[int], Optional[str], str, bool]


class ObjectError(Exception):
    """An object could not be read to its end (unreadable, damaged, or badly configured).

    store: True when the store, or the way to it, failed and not what the object
    holds: the object could not be opened, its bytes stopped coming, or the store
    could not be asked about it after the read. Such a failure can pass by itself,
    and says nothing about the object. False for everything else: bytes that did
    arrive and cannot be decoded or parsed, a key the store does not take.
    """

    def __init__(self, message: str = "", store: bool = False) -> None:
        Exception.__init__(self, message)
        self.store = store


class ObjectReplaced(ObjectError):
    """The object is not the one the listing described any more: it was replaced, or
    written to, after it was listed. What was read of it is not to be taken for the
    content its etag stands for (see `process_object`)."""


@dataclass
class IndexRule:
    """ "Index the files under this prefix as this source type into this index."

    id, name: identity of the rule.
    index: Trailgrep index name, without the `trailgrep-` engine prefix.
    source_type: id in the source registry, for example `aws:cloudtrail`. Becomes `_type`.
    prefix: plain key prefix an object must have.
    key_regex: unanchored regex the key must also match.
    compression: `none`, `gzip`, `zstd` or `auto`.
    format: `jsonl`, `json_array`, `json_concat`, `cloudtrail`, `csv`, `text`, `parquet`
        or `auto`.
    steps: transform steps, see `trailgrep.ingest.transforms`.

    `key_regex`, `compression`, `format` and `steps` may be None, which means "what the
    source type says": its key regex, its default compression and format, and a single
    `normalize` step. An unknown source type means no regex, `auto` and no steps.

    Three optional fields of the source type change how records are read. `parse_line`
    turns each line of a text object into the record (None skips the line).
    `line_parser` makes such a function anew for every object, for formats where a line
    can only be read with an earlier line of the same file (a header). `unwrap` names
    keys of JSON wrapper objects: an object in which exactly one of them holds an array
    is replaced by the elements of that array. See `object_records`.

    trusted: the rule was written by the operator in a local file, so its `python` steps
        may run. Rules that arrive through the API are never trusted.
    """

    id: str
    name: str
    index: str
    source_type: str
    prefix: str = ""
    key_regex: Optional[str] = None
    compression: Optional[str] = None
    format: Optional[str] = None
    steps: Optional[List[Dict[str, Any]]] = None
    trusted: bool = False


class ObjectStats(ParseStats):
    """What happened while one object was processed.

    max_rejects: keep the first this many records the format reader refused, in
        `rejects`; the ones after them are only counted, by reason, in `more_rejects`.
        0 (the default) keeps none, and then a refused record costs what it always did.
    mask: the rule's `TextMask`. The text of a refused record goes through it before it
        is kept, here, so text that the rule would have masked never leaves this object.
        Without one the text is kept as it is.
    """

    def __init__(self, max_rejects: int = 0, mask: Optional[TextMask] = None) -> None:
        ParseStats.__init__(self)
        self.events = 0           # events yielded
        self.time_fallbacks = 0   # events whose time came from a fallback
        self.empty_ecs = 0        # events a normalisation found none of its fields in
        self.wrapped_json = 0     # events that still hold their JSON document as text
        # The field names of the newest event of each kind; never a value.
        self.fallback_fields: Tuple[str, ...] = ()
        self.empty_ecs_fields: Tuple[str, ...] = ()
        self.wrapped_field: Optional[str] = None
        self.step_errors = 0      # times a transform step raised and was skipped
        self.error: Optional[str] = None  # first step error, or why reading stopped
        self.rejects: List[Reject] = []
        self.more_rejects: Dict[str, int] = {}
        self._max_rejects = int(max_rejects or 0)
        self._mask = mask or _KEEP_AS_IS
        if self._max_rejects > 0:
            self.on_reject = self._refused

    def _refused(self, code: str, text: Optional[str], line: Optional[int] = None,
                 offset: Optional[int] = None, cut: bool = False) -> None:
        """`ParseStats.on_reject`: keep one refused record, or count it."""
        if len(self.rejects) >= self._max_rejects:
            self.more_rejects[code] = self.more_rejects.get(code, 0) + 1
            return
        kept, status, truncated = self._mask.keep(text, cut)
        self.rejects.append((code, self.format, line, offset, kept, status, truncated))

    def step_failed(self, err: Exception) -> None:
        """Count a transform step that raised; keep the first message."""
        self.step_errors += 1
        if self.error is None:
            self.error = "transform step failed: %s: %s" % (type(err).__name__, err)

    def quality(self) -> Tuple[int, int, int, int]:
        """`(events, time fallbacks, events without ecs, wrapped events)` so far."""
        return self.events, self.time_fallbacks, self.empty_ecs, self.wrapped_json

    def examples(self) -> Dict[str, List[str]]:
        """For each kind of problem that was counted: a few field names of the newest
        such event (`safe_fields`), or the one field that wraps the document."""
        found: Dict[str, List[str]] = {}
        if self.time_fallbacks:
            found["time_fallbacks"] = safe_fields(self.fallback_fields)
        if self.empty_ecs:
            found["empty_ecs"] = safe_fields(self.empty_ecs_fields)
        if self.wrapped_json and self.wrapped_field:
            found["wrapped_json"] = [self.wrapped_field]
        return found


def safe_fields(names: Any, limit: int = EXAMPLE_FIELDS) -> List[str]:
    """Up to `limit` of the top-level field names of an event, sorted, for a message a
    person reads. Names only: no value is ever part of it. A name of more than 24
    characters, or with characters other than letters, digits and `_ . - @`, is left
    out, and so is `ecs`."""
    found = sorted(name for name in names or ()
                   if type(name) is str and name != "ecs" and _SAFE_FIELD.match(name))
    return found[:limit]


def _wrapped(event: Dict[str, Any], stats: ObjectStats) -> bool:
    """True, and counted, when a wrapper field of the event holds a JSON object as text."""
    for name in WRAPPER_FIELDS:
        value = event.get(name)
        if type(value) is not str or len(value) < 2:
            continue
        if value[0] != "{" and not value[0].isspace():
            continue
        text = value.strip()
        if text[:1] != "{" or text[-1:] != "}":
            continue
        if stats.wrapped_json < WRAPPED_CONFIRMED:
            try:
                inner = jsondepth.loads(text, None, jsonnumber.loads)
            except (ValueError, RecursionError):
                continue
            if type(inner) is not dict or not inner:
                continue
        stats.wrapped_json += 1
        stats.wrapped_field = name
        return True
    return False


_KEEP_AS_IS = TextMask()


class CompiledRule(object):
    """An IndexRule with its source type, regex and steps resolved, ready to run.

    Compile a rule once and pass the result to `process_object` for every object;
    compiling loads lookup tables and builds regexes.
    """

    def __init__(self, rule: IndexRule, tables: Any = None):
        source = get_source(rule.source_type)
        self.rule = rule
        self.source = source
        self.format = rule.format or (source.default_format if source else "auto")
        self.compression = rule.compression or (source.default_compression if source else "auto")
        if self.format not in FORMATS:
            raise FormatError("rule %s: unknown format %r" % (rule.id, self.format))
        if self.compression not in COMPRESSIONS:
            raise FormatError("rule %s: unknown compression %r" % (rule.id, self.compression))
        key_regex = rule.key_regex
        if key_regex is None and source is not None:
            key_regex = source.key_regex
        self.key_pattern = re.compile(key_regex) if key_regex else None
        steps = rule.steps
        if steps is None:
            steps = [{"type": "normalize"}]
        self.steps: List[Step] = compile_steps(
            steps, source, allow_python=bool(getattr(rule, "trusted", False)), tables=tables)
        # What the rule's privacy steps mean for a record that never becomes an event.
        self.text_mask = TextMask(steps)
        paths = source.timestamp_paths if source else ()
        self.extract_time = make_time_extractor(paths) if paths else None
        # Optional source hooks; older source definitions do not have these fields.
        self.parse_line = getattr(source, "parse_line", None)
        self.line_parser = getattr(source, "line_parser", None)
        unwrap = getattr(source, "unwrap", None) or ()
        self.unwrap = (unwrap,) if isinstance(unwrap, str) else tuple(unwrap)
        # Whether an event of this rule should come out with `ecs`: the source type has
        # a normalisation and the rule runs it. A normalisation also writes what is
        # true of every event of the source (its provider, say), so "nothing was
        # found in the record" is the `ecs` an empty record gets, not only no `ecs`.
        normalize = getattr(source, "normalize", None)
        self.expects_ecs = bool(
            normalize is not None
            and any(isinstance(step, dict) and step.get("type") == "normalize"
                    for step in steps))
        self.ecs_of_nothing: Any = None
        if self.expects_ecs:
            try:
                self.ecs_of_nothing = normalize({}) or None
            except Exception:  # noqa: BLE001 - then only a missing `ecs` counts
                self.ecs_of_nothing = None
        # Whether its records are JSON documents of the source itself, so that one
        # that carries a JSON document as text was wrapped on the way.
        self.reads_json = bool(
            source is not None and source.default_format in JSON_FORMATS
            and self.format in JSON_FORMATS and self.parse_line is None
            and self.line_parser is None)

    def line_hook(self) -> Optional[Callable[[str], Any]]:
        """The line parser for one object, or None.

        Call it once per object: a source whose lines depend on a header gets a new
        parser, without state from another file.
        """
        if self.line_parser is not None:
            return self.line_parser()
        return self.parse_line

    def matches(self, key: str) -> bool:
        """True when the rule applies to an object key."""
        if not key.startswith(self.rule.prefix):
            return False
        return self.key_pattern is None or self.key_pattern.search(key) is not None


def compile_rule(rule: Union[IndexRule, CompiledRule], tables: Any = None) -> CompiledRule:
    """Resolve a rule against the source registry and build its steps.

    tables: where `lookup`, `geoip` and `threat_intel` steps read named tables from; see
        `trailgrep.ingest.transforms.compile_steps`.
    """
    return rule if isinstance(rule, CompiledRule) else CompiledRule(rule, tables)


def object_records(raw: Any, plan: CompiledRule, key: str, stats: ParseStats,
                   on_line: Optional[Callable[[Optional[str]], None]] = None
                   ) -> Iterator[Dict[str, Any]]:
    """The records of one object, read the way the rule's source type says.

    The format reader decodes the object and opens wrapper objects. The source's line
    parser then reads the text: every line of a text object, and the string `message`
    of a record that came out of JSON. A CloudWatch subscription file is such a case:
    its log lines sit inside JSON, so each one is parsed and its fields take the place
    of `message`, next to the log group and stream the record already carries.

    A text line the parser raises on is counted as a bad record. A JSON record whose
    `message` does not parse is kept as it is.

    on_line: called with each line just before it is parsed, and with None for a record
        that has no line. The preview uses it to show what an event was made from.
    """
    parse = plan.line_hook()
    if parse is None:
        return read_records(raw, plan.format, plan.compression, key, stats,
                            unwrap=plan.unwrap)
    text = []  # set once the format reader hands a line to `text_line`

    def text_line(line: str) -> Any:
        if not text:
            text.append(True)
        if on_line is not None:
            on_line(line)
        return parse(line)

    records = read_records(raw, plan.format, plan.compression, key, stats,
                           parse_line=text_line, unwrap=plan.unwrap)
    return _parse_messages(records, parse, text, on_line)


def _parse_messages(records: Iterator[Dict[str, Any]], parse: Callable[[str], Any],
                    text: List[bool],
                    on_line: Optional[Callable[[Optional[str]], None]]
                    ) -> Iterator[Dict[str, Any]]:
    for record in records:
        if text:  # a text object: the reader has parsed every line already
            yield record
            continue
        line = record.get("message")
        if type(line) is not str:
            if on_line is not None:
                on_line(None)
            yield record
            continue
        if on_line is not None:
            on_line(line)
        try:
            parsed = parse(line)
        except Exception:  # noqa: BLE001 - keep the record; its message is free text
            parsed = None
        if type(parsed) is not dict or not parsed:
            if len(record) > 1:
                yield record
            continue
        if len(record) > 1:
            merged = {name: value for name, value in record.items() if name != "message"}
            merged.update(parsed)
            parsed = merged
        yield parsed


def _changed(err: BaseException, confirm: Optional[Callable[[], None]],
             info: ObjectInfo) -> Optional[ObjectChanged]:
    """The ObjectChanged behind a failed read, or None. A reader may wrap the error of
    the stream in one of its own. A body that broke off asks for its rest with the
    condition, and a store that refuses it (status 412) says the same thing. And a
    read can fail in another way because the object was replaced under it; so the
    store is asked as well, where it can be."""
    seen = err  # type: Optional[BaseException]
    for _ in range(8):
        if seen is None:
            break
        if isinstance(seen, ObjectChanged):
            return seen
        if getattr(seen, "status", None) == 412:
            return ObjectChanged(info.key, info.etag)
        seen = seen.__cause__ or seen.__context__
    if confirm is not None:
        try:
            confirm()
        except ObjectChanged as found:
            return found
        except Exception:  # noqa: BLE001 - it cannot be asked: the first error stands
            pass
    return None


class _Watched(object):
    """The stream of an object as the store handed it out, which notes whether a read
    of it failed (`broke`). A reader above it raises for two reasons that look alike
    from outside: the bytes stopped coming, or the bytes that came cannot be decoded.
    Only the first is a failure of the store (`ObjectError.store`)."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self.broke = False

    def read(self, size: int = -1) -> bytes:
        try:
            return self._stream.read(size)
        except Exception:
            self.broke = True
            raise

    def __getattr__(self, name: str) -> Any:
        found = getattr(self._stream, name)
        if not name.startswith("read") or not callable(found):
            return found

        def guarded(*args: Any, **options: Any) -> Any:
            try:
                return found(*args, **options)
            except Exception:
                self.broke = True
                raise

        return guarded


def process_object(store: ObjectStore, info: ObjectInfo, rule: Union[IndexRule, CompiledRule],
                   now: Optional[datetime] = None,
                   stats: Optional[ObjectStats] = None) -> Iterator[Dict[str, Any]]:
    """Yield the finished events of one object, in the order they appear in it.

    now: the ingest time written to `_ingest_time`; the current time when omitted.
    stats: filled in as the object is read.

    Event time comes from an `extract_timestamp` step, else from the source type's
    timestamp paths, else from the previous event, else from the object's last-modified
    time. `_id` hashes the object key and the event's position among the events the
    object yields, so reading the same object again gives the same ids.

    Raises ObjectError when the object cannot be read to its end. Events yielded before
    that are complete and valid. The error says whether it was the store that failed
    (`ObjectError.store`) or what the object holds: a caller that gives an object up
    after some attempts counts the second kind only, if it can.

    The object is read as the one `info` describes, not as whatever is under its key
    by now (`trailgrep.objstore.open_listed`). One that was replaced or written to
    after it was listed raises ObjectReplaced: whoever keeps a record per etag must
    record nothing for it, because the next listing shows it under another etag and
    it is read again then. With a built-in store that is found out before an event
    of the changed content is yielded: when the object is opened, for a local
    folder after each read of the file, and when a body that broke off is refused
    its rest because the object is another one by then. A store that cannot hold a
    read to the listing (a plugin's, or a wrapper around a store) is asked for the
    object once more after its last event, and when it could not be read to its
    end; the events that were yielded before that have then to be taken back by the
    caller, as far as it still can.
    """
    plan = compile_rule(rule)
    if stats is None:
        stats = ObjectStats()
    key = info.key
    source_type = plan.rule.source_type
    steps = plan.steps
    extract_time = plan.extract_time
    ingest_time = to_rfc3339(parse_time(now) if now is not None else datetime.now(UTC))
    object_time = to_rfc3339(parse_time(info.last_modified))
    expects_ecs = plan.expects_ecs
    ecs_of_nothing = plan.ecs_of_nothing
    reads_json = plan.reads_json
    last_time: Optional[str] = None
    metadata = {"rule_id": plan.rule.id, "rule": plan.rule.name, "index": plan.rule.index,
                "key": key}
    ordinal = 0
    try:
        raw, confirm = open_listed(store, info)
    except ObjectChanged as err:
        raise ObjectReplaced(str(err))
    except Exception as err:
        # The store did not hand the object out. Only a key it does not take is a
        # matter of the object: asking again gives the same.
        raise ObjectError("cannot open %s: %s: %s" % (key, type(err).__name__, err),
                          store=not isinstance(err, InvalidKey))
    raw = _Watched(raw)
    asked = False   # the store is being asked about the object after the read
    try:
        records = object_records(raw, plan, key, stats)
        for record in records:
            # Source keys must not shadow reserved fields. Few records have such keys,
            # so look before paying for the call.
            for name in record:
                if name[:1] == "_":
                    record = rename_reserved(record)
                    break
            if steps:
                produced = apply_steps(steps, record, metadata, stats.step_failed)
                if produced is None:
                    continue
                events = produced if type(produced) is list else (produced,)
            else:
                events = (record,)
            for event in events:
                when = event.get(TIME_FIELD)
                if when is None and extract_time is not None:
                    when = extract_time(event)
                if when is None:
                    when = last_time or object_time
                    stats.time_fallbacks += 1
                    stats.fallback_fields = tuple(event)
                if expects_ecs:
                    ecs = event.get("ecs")
                    if (ecs is None or ecs == ecs_of_nothing) \
                            and not (reads_json and _wrapped(event, stats)):
                        stats.empty_ecs += 1
                        stats.empty_ecs_fields = tuple(event)
                elif reads_json:
                    _wrapped(event, stats)
                last_time = when
                event["_time"] = when
                event["_type"] = source_type
                event["_id"] = event_id(key, ordinal)
                event["_file"] = key
                event["_ingest_time"] = ingest_time
                values, long_value = all_values_and_long(event)
                event["_all"] = values
                if long_value:
                    paths = long_value_paths(event)
                    if paths:
                        event["_long"] = paths
                ordinal += 1
                stats.events = ordinal
                yield event
        if confirm is not None:
            asked = True
            confirm()
    except ObjectError:
        raise
    except Exception as err:
        changed = _changed(err, confirm, info)
        if changed is not None:
            raise ObjectReplaced(str(changed))
        stats.error = "%s: %s" % (type(err).__name__, err)
        raise ObjectError("cannot read %s: %s" % (key, stats.error),
                          store=raw.broke or asked)
    finally:
        close = getattr(raw, "close", None)
        if close is not None:
            close()
