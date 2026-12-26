"""Recognise a source type from what a log file holds, not from what it is called.

Discovery first tries each source type's key pattern. That fails for logs kept under
other names: an export, a copy in another bucket layout, a public data set. This module
looks at a few records instead and compares them with the reference samples every source
type carries.

Two kinds of evidence:

- A JSON record is compared by its field names. The score is the share of names it has
  in common with the closest sample of a source type (shared names over all names of
  both, so extra and missing fields both count against it).
- A text line is handed to each source type's line parser. The score is the share of
  lines the parser turns into fields.

Both give a number from 0 to 1. `recognise` returns the candidates above a floor, best
first. It never raises on odd input and reads nothing itself; the caller hands it
records as the format reader yields them.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from . import SourceType, list_sources

__all__ = ["Candidate", "recognise", "record_names"]

MIN_RECORD_SCORE = 0.5    # field names shared with the closest sample
MIN_LINE_SCORE = 0.8      # lines the parser understood
MIN_LINE_FIELDS = 3       # a parsed line must give at least this many fields
MAX_RECORDS = 50
# Source types that accept anything; they are what the caller falls back to, never a find.
_GENERIC = ("custom:json", "custom:csv", "custom:text")
# Line parsers that read almost any line. They only win when nothing specific does.
_PERMISSIVE = ("syslog:rfc3164", "syslog:rfc5424")


class Candidate(object):
    """One source type that fits, with how well and why."""

    __slots__ = ("source_type", "title", "score", "evidence")

    def __init__(self, source_type: str, title: str, score: float, evidence: str):
        self.source_type = source_type
        self.title = title
        self.score = score
        self.evidence = evidence

    def to_dict(self) -> Dict[str, Any]:
        return {"source_type": self.source_type, "name": self.title,
                "score": round(self.score, 2), "evidence": self.evidence}


def record_names(record: Dict[str, Any]) -> FrozenSet[str]:
    """The field names that describe a record's shape: its own keys and, one level down,
    the keys of its objects. Two levels tell CloudTrail from other AWS JSON, which share
    names such as `eventTime` at the top."""
    names = set()
    for key, value in record.items():
        key = str(key)
        names.add(key)
        if isinstance(value, dict):
            for inner in value:
                names.add(key + "." + str(inner))
    return frozenset(names)


def _unwrapped(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Records inside a wrapper such as `{"records": [...]}`; else the record itself."""
    if len(record) <= 3:
        lists = [value for value in record.values()
                 if isinstance(value, list) and value and all(isinstance(item, dict)
                                                              for item in value[:5])]
        if len(lists) == 1:
            return [item for item in lists[0][:MAX_RECORDS] if isinstance(item, dict)]
    return [record]


def _is_line(record: Dict[str, Any]) -> bool:
    return len(record) == 1 and isinstance(record.get("message"), str)


def _sample_shapes() -> List[Tuple[SourceType, List[FrozenSet[str]]]]:
    shapes = []
    for source in list_sources():
        if source.id in _GENERIC:
            continue
        found = []
        for sample in source.samples or ():
            if not isinstance(sample, dict) or _is_line(sample):
                continue
            for inner in _unwrapped(sample):
                names = record_names(inner)
                if len(names) >= 3:
                    found.append(names)
        if found:
            shapes.append((source, found))
    return shapes


def _line_parsers() -> List[Tuple[SourceType, Callable[[], Callable[[str], Any]]]]:
    parsers = []
    for source in list_sources():
        if source.id in _GENERIC:
            continue
        if source.line_parser is not None:
            parsers.append((source, source.line_parser))
        elif source.parse_line is not None:
            parsers.append((source, (lambda parse=source.parse_line: parse)))
    return parsers


def _jaccard(left: FrozenSet[str], right: FrozenSet[str]) -> float:
    union = len(left | right)
    return len(left & right) / float(union) if union else 0.0


def _by_records(records: Sequence[Dict[str, Any]]) -> List[Candidate]:
    shapes = [record_names(record) for record in records]
    shapes = [names for names in shapes if len(names) >= 3]
    if not shapes:
        return []
    out = []
    for source, samples in _sample_shapes():
        total = 0.0
        for names in shapes:
            total += max(_jaccard(names, sample) for sample in samples)
        score = total / len(shapes)
        if score >= MIN_RECORD_SCORE:
            out.append(Candidate(source.id, source.title, score,
                                 "%d%% of the field names match the reference events of "
                                 "this source type" % round(score * 100)))
    return out


def _by_lines(lines: Sequence[str]) -> List[Candidate]:
    lines = [line for line in lines if line.strip()]
    if not lines:
        return []
    out = []
    for source, make in _line_parsers():
        try:
            parse = make()
        except Exception:  # noqa: BLE001 - a broken parser is no candidate
            continue
        understood = 0
        counted = 0
        for line in lines:
            try:
                parsed = parse(line)
            except Exception:  # noqa: BLE001
                parsed = None
            if parsed is None or parsed == {}:
                continue  # a header or a comment: neither for nor against
            counted += 1
            if isinstance(parsed, dict) and len(parsed) >= MIN_LINE_FIELDS \
                    and not (len(parsed) == 1 and "message" in parsed):
                understood += 1
        if not counted:
            continue
        score = understood / float(counted)
        if source.id in _PERMISSIVE:
            score *= 0.85  # reads nearly anything; a specific parser should win a tie
        if score >= MIN_LINE_SCORE * (0.85 if source.id in _PERMISSIVE else 1.0):
            out.append(Candidate(source.id, source.title, score,
                                 "its line parser read %d of %d sample lines"
                                 % (understood, counted)))
    return out


def recognise(records: Sequence[Dict[str, Any]],
              limit: int = 3) -> List[Candidate]:
    """Source types that fit these records, best first; empty when none does.

    records: the first records of one object as the format reader yields them with the
        format `auto`: parsed JSON objects, or `{"message": line}` for text.
    """
    flat: List[Dict[str, Any]] = []
    lines: List[str] = []
    for record in list(records)[:MAX_RECORDS]:
        if not isinstance(record, dict):
            continue
        if _is_line(record):
            lines.append(record["message"])
            continue
        flat.extend(_unwrapped(record))
    found: List[Candidate] = []
    try:
        if flat:
            found.extend(_by_records(flat[:MAX_RECORDS]))
        if lines:
            found.extend(_by_lines(lines))
    except Exception:  # noqa: BLE001 - recognition is advice; it must not break discovery
        return []
    found.sort(key=lambda item: (-item.score, item.source_type))
    return found[:max(1, int(limit))]


def best(records: Sequence[Dict[str, Any]], margin: float = 0.05) -> Optional[Candidate]:
    """The one source type that clearly fits best, or None when it is a close call."""
    found = recognise(records, limit=2)
    if not found:
        return None
    if len(found) > 1 and found[0].score - found[1].score < margin:
        return None
    return found[0]
