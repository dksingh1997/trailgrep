"""Preview: parse sample files or events exactly as ingest would, and explain each event.

For every sample event the preview returns the raw record, the parsed fields, the
normalised `ecs` fields, the timestamp that was chosen and how, and warnings. It uses
the compiled rule that ingest uses (`trailgrep.ingest.compile_rule`): the same format
reader, the same line parser, the same transform steps and the same order of
timestamp sources as `trailgrep.ingest.process_object`. Nothing is written anywhere.
"""

from __future__ import annotations

import copy
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional

from trailgrep.core import parse_time, rename_reserved, to_rfc3339
from trailgrep.ingest import (
    CompiledRule,
    ObjectStats,
    apply_steps,
    make_time_extractor,
    object_records,
)
from trailgrep.ingest.transforms import TIME_FIELD
from trailgrep.objstore import ObjectInfo

DEFAULT_EVENTS = 10
MAX_EVENTS = 50
MAX_FILES = 3
SAMPLE_KEY = "preview/samples.ndjson"


class MemoryStore(object):
    """An object store that holds the sample events of a request, and nothing else."""

    def __init__(self, objects: Dict[str, bytes]):
        self._objects = dict(objects)
        self._when = datetime.now(timezone.utc)

    def list(self, prefix: str = "") -> Iterator[ObjectInfo]:
        for key in sorted(self._objects):
            if key.startswith(prefix):
                yield self.info(key)

    def info(self, key: str) -> ObjectInfo:
        return ObjectInfo(key=key, size=len(self._objects[key]), etag="sample",
                          last_modified=self._when)

    def open(self, key: str) -> Any:
        return io.BytesIO(self._objects[key])


def samples_object(samples: List[Any]) -> bytes:
    """Sample events as the bytes of one object: text lines when every sample is a
    string, newline-delimited JSON otherwise."""
    if samples and all(isinstance(item, str) for item in samples):
        return ("\n".join(samples) + "\n").encode("utf-8")
    lines = []
    for item in samples:
        if isinstance(item, str):
            item = {"message": item}
        lines.append(json.dumps(item, separators=(",", ":"), ensure_ascii=False))
    return ("\n".join(lines) + "\n").encode("utf-8")


def _time_source(plan: CompiledRule) -> List[Any]:
    """One extractor per timestamp path of the source type, in the order ingest tries."""
    paths = plan.source.timestamp_paths if plan.source is not None else ()
    return [(path, make_time_extractor([path])) for path in paths]


def _known_fields(plan: CompiledRule) -> Optional[set]:
    """Top-level field names of the source type's reference samples, or None when the
    source type has none (a custom source: every field is the customer's own)."""
    source = plan.source
    if source is None or not source.samples or source.category == "custom":
        return None
    known: set = set()
    for sample in source.samples:
        items = [sample]
        for key in source.unwrap:
            if isinstance(sample.get(key), list):
                items = [item for item in sample[key] if isinstance(item, dict)]
        for item in items:
            known.update(str(name) for name in item)
            # A sample that is one wrapper object ({"event": {...}}, as a webhook sends
            # it) also says which names the event has when it arrives without the
            # wrapper, as it does through an HEC sender.
            if len(item) == 1:
                inner = next(iter(item.values()))
                if isinstance(inner, dict):
                    known.update(str(name) for name in inner)
    if known == {"message"}:
        return None  # line-oriented samples say nothing about the parsed field names
    return known


_MAGIC = ((b"\x1f\x8b", "gzip"), (b"\x28\xb5\x2f\xfd", "zstd"))


def _compressed_as(store: Any, key: str) -> Optional[str]:
    """`gzip` or `zstd` when the object starts with that format's marker."""
    try:
        stream = store.open(key)
        try:
            head = stream.read(4)
        finally:
            stream.close()
    except Exception:  # noqa: BLE001 - the read that follows reports it
        return None
    for magic, name in _MAGIC:
        if head[:len(magic)] == magic:
            return name
    return None


def preview_objects(store: Any, infos: List[ObjectInfo], plan: CompiledRule,
                    limit: int = DEFAULT_EVENTS) -> Dict[str, Any]:
    """Parse the given objects and describe up to `limit` events.

    Returns `files`, `events` and `summary`. Each event has `raw` (always text: the
    line, or the record as compact JSON), `parsed` (the event's own fields after the
    transform steps), `normalised` (its `ecs` object), `timestamp` (`value`, `source`,
    `field`, `explanation`), `time` and `time_source` (the same in two flat fields:
    the chosen time, and the field it was read from or else how it was chosen),
    `warnings` and `file`.
    """
    limit = max(1, min(int(limit), MAX_EVENTS))
    events: List[Dict[str, Any]] = []
    files: List[Dict[str, Any]] = []
    per_path = _time_source(plan)
    known = _known_fields(plan)
    unknown: Dict[str, int] = {}
    counts = {"bad_records": 0, "dropped": 0, "missing_time": 0, "unparsed": 0,
              "step_errors": 0}
    metadata_base = {"rule_id": plan.rule.id, "rule": plan.rule.name,
                     "index": plan.rule.index}
    for info in infos[:MAX_FILES]:
        if len(events) >= limit:
            break
        stats = ObjectStats()
        modified = to_rfc3339(parse_time(info.last_modified), "s")
        entry: Dict[str, Any] = {"key": info.key, "size": info.size,
                                 "last_modified": modified, "modified_at": modified,
                                 "events": 0, "bad_records": 0, "error": None}
        files.append(entry)
        packed = _compressed_as(store, info.key) if plan.compression == "none" else None
        if packed:
            entry["error"] = ("This file is %s-compressed, but the compression is set to "
                              "none. Choose %s or auto." % (packed, packed))
            continue
        line_seen: Dict[str, str] = {}

        def note_line(line: Optional[str], _seen: Dict[str, str] = line_seen) -> None:
            if line is None:
                _seen.pop("line", None)
            else:
                _seen["line"] = line
        object_time = to_rfc3339(parse_time(info.last_modified))
        last_time: Optional[str] = None
        metadata = dict(metadata_base, key=info.key)
        raw = None
        try:
            raw = store.open(info.key)
            records = object_records(raw, plan, info.key, stats, on_line=note_line)
            for record in records:
                if len(events) >= limit:
                    break
                if "line" in line_seen:
                    shown: Any = line_seen.pop("line")
                elif set(record) == {"message"} and isinstance(record["message"], str):
                    shown = record["message"]
                else:
                    shown = json.dumps(record, ensure_ascii=False, separators=(",", ":"),
                                       default=str)
                if any(str(name)[:1] == "_" for name in record):
                    record = rename_reserved(record)
                problems: List[str] = []

                def failed(err: Exception, _problems: List[str] = problems) -> None:
                    counts["step_errors"] += 1
                    _problems.append("A transform step failed and was skipped for this "
                                     "event: %s: %s" % (type(err).__name__, err))

                produced = apply_steps(plan.steps, record, metadata, failed) \
                    if plan.steps else record
                if produced is None:
                    counts["dropped"] += 1
                    events.append({"raw": shown, "parsed": None, "normalised": None,
                                   "timestamp": None, "time": None, "time_source": None,
                                   "dropped": True, "file": info.key,
                                   "warnings": problems + ["A transform step drops this "
                                                           "event; it would not be "
                                                           "indexed."]})
                    continue
                for event in (produced if type(produced) is list else [produced]):
                    warnings = list(problems)
                    when = event.get(TIME_FIELD)
                    stamp: Dict[str, Any]
                    if when is not None:
                        stamp = {"value": when, "source": "transform", "field": None,
                                 "explanation": "Set by an extract_timestamp step."}
                    else:
                        if plan.extract_time is not None:
                            when = plan.extract_time(event)
                        if when is not None:
                            field = next((path for path, extract in per_path
                                          if extract(event) is not None), None)
                            stamp = {"value": when, "source": "field", "field": field,
                                     "explanation": "Read from the field `%s`." % (field,)}
                        elif last_time is not None:
                            when = last_time
                            stamp = {"value": when, "source": "previous_event",
                                     "field": None,
                                     "explanation": "No time in this event; it gets the "
                                                    "time of the event before it."}
                        else:
                            when = object_time
                            stamp = {"value": when, "source": "file_modified",
                                     "field": None,
                                     "explanation": "No time in this event; it gets the "
                                                    "time the file was last modified."}
                        if stamp["source"] not in ("field",):
                            counts["missing_time"] += 1
                            warnings.append(
                                "No timestamp was found in this event. Add an "
                                "extract_timestamp step that names the field holding the "
                                "time, or searches by time will be imprecise.")
                    last_time = when
                    normalised = event.get("ecs") if isinstance(event.get("ecs"), dict) \
                        else {}
                    parsed = {name: value for name, value in event.items()
                              if name not in ("ecs", TIME_FIELD)}
                    if set(parsed) == {"message"}:
                        counts["unparsed"] += 1
                        warnings.append(
                            "This line was not split into fields; it is kept whole in "
                            "`message`. Choose another format, or add a parse step "
                            "(parse_kv, parse_regex, parse_grok, parse_json_fields).")
                    elif plan.source is not None and plan.source.normalize is not None \
                            and not normalised:
                        warnings.append(
                            "No normalised fields came out, so this does not look like "
                            "%s. Check the source type and the format."
                            % (plan.source.title,))
                    if known is not None:
                        for name in parsed:
                            if name not in known:
                                unknown[name] = unknown.get(name, 0) + 1
                    events.append({"raw": shown, "parsed": parsed, "normalised": normalised,
                                   "timestamp": stamp, "time": stamp["value"],
                                   "time_source": stamp["field"] or stamp["source"],
                                   "dropped": False, "file": info.key,
                                   "warnings": warnings})
                    entry["events"] += 1
                    if len(events) >= limit:
                        break
        except Exception as err:  # noqa: BLE001 - shown to the person previewing
            entry["error"] = ("This file could not be read to its end: %s: %s. Check the "
                              "format and the compression." % (type(err).__name__, err))
        finally:
            if raw is not None and hasattr(raw, "close"):
                raw.close()
        entry["bad_records"] = stats.bad_records
        counts["bad_records"] += stats.bad_records
    summary: Dict[str, Any] = dict(counts)
    summary["events"] = sum(1 for event in events if not event["dropped"])
    summary["unknown_fields"] = sorted(unknown)
    warnings_all: List[str] = []
    if counts["bad_records"]:
        warnings_all.append(
            "%d record%s could not be parsed as %s and would be skipped. Check the format."
            % (counts["bad_records"], "" if counts["bad_records"] == 1 else "s",
               plan.format))
    for entry in files:
        if entry["error"]:
            warnings_all.append("%s: %s" % (entry["key"], entry["error"]))
    if unknown:
        warnings_all.append(
            "%d field%s not in Trailgrep's reference samples for this source type: %s. They "
            "are indexed and searchable; they are only not mapped to normalised fields."
            % (len(unknown), " is" if len(unknown) == 1 else "s are",
               ", ".join(sorted(unknown)[:12])))
    if files and not events and not warnings_all:
        warnings_all.append("The sample holds no events. Check the prefix, the format and "
                            "the compression.")
    return {"files": files, "events": events, "summary": summary, "warnings": warnings_all}


__all__ = ["DEFAULT_EVENTS", "MAX_EVENTS", "MAX_FILES", "MemoryStore", "SAMPLE_KEY",
           "preview_objects", "samples_object"]
