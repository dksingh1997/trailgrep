"""Write an engine query (the DSL `trailgrep.query.compile_engine_filter` returns) in the
engine's own query language, which is what a delete task takes.

    to_text({"match_phrase": {"user.name": "alice"}})   ->  user.name:"alice"

The forms written, and no others:

    match_all                      *
    match_phrase                   field:"the tokens"
    range                          field:[low TO high]   ({ } for a bound left out, * open)
    exists                         field:*
    term on `_long`                _long:"field"
    bool                           ( a AND b ), ( a OR b ), NOT c

`Untranslatable` is raised for everything else (a wildcard, a set of terms). A number
bound is written as its digits, and the engine then also compares it with text values,
which a number bound in the DSL does not. So the text is not trusted on its own: the
caller counts what both forms match and what they match together, and deletes only when
the three counts are equal (`trailgrep.lifecycle.deletions`).

`bounded` adds the time range of a deletion to the text. A delete task has a time range
of its own (`start_timestamp`, `end_timestamp`), but Quickwit 0.9.3 uses it only to pick
the splits it rewrites: a matching event outside the range that shares a split with one
inside it is removed too (issue 7201 of the Quickwit repository; reported, with a
contributor's remark that the range is "only used when picking splits", not confirmed
by a maintainer). The range inside the query is what bounds the events.

The bound can be written in three ways (`TIME_STYLES`): epoch seconds, which is the form
that issue reports as working on the timestamp field; RFC 3339, which is the form the
query language reference names for datetime values; and RFC 3339 with its colons
escaped, as the reference lists the colon among the reserved characters. Which of them
the engine reads is not known here, so the caller tries them in this order and uses
the first one the three counts agree on.

Checked against the fake engine's parser only; the syntax is that of the Quickwit 0.9
query language reference.
"""

import math
import re
import time
from typing import Any, Dict, List, Optional

__all__ = ["to_text", "bounded", "TIME_STYLES", "Untranslatable"]

#: The ways a time bound is written, in the order they are tried.
TIME_STYLES = ("epoch", "rfc3339", "rfc3339-escaped")

_FIELD = re.compile(r"[A-Za-z_@][A-Za-z0-9_@.\-]*\Z")
#: Characters of a range bound that are written as they are. Any other is escaped.
_PLAIN = re.compile(r"[A-Za-z0-9_.@/,;=%#&$|-]")


class Untranslatable(ValueError):
    """The filter has a part the engine's query language cannot say."""


def _instant(seconds: Optional[int], style: str) -> str:
    if seconds is None:
        return "*"
    if style == "epoch":
        return "%d" % int(seconds)
    try:
        written = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(seconds)))
    except (ValueError, OverflowError, OSError):
        raise Untranslatable("the time %r cannot be written as a date" % (seconds,))
    return written.replace(":", "\\:") if style == "rfc3339-escaped" else written


def bounded(text: str, start: Optional[int], end: Optional[int],
            field: str = "_time", style: str = "epoch") -> str:
    """`text` for the events whose time is in `[start, end)` (epoch seconds; None is
    open) and no others. `style` is one of `TIME_STYLES`."""
    if start is None and end is None:
        return text
    if style not in TIME_STYLES:
        raise ValueError("style must be one of %s" % ", ".join(TIME_STYLES))
    clause = "%s:[%s TO %s}" % (_field(field), _instant(start, style), _instant(end, style))
    text = text.strip()
    if text == "*":
        return clause
    return "%s AND %s" % (text if _grouped(text) else "(%s)" % text, clause)


def _grouped(text: str) -> bool:
    """Whether the text is one pair of parentheses around everything."""
    if not text.startswith("("):
        return False
    depth, quoted, at = 0, False, 0
    while at < len(text):
        char = text[at]
        if char == "\\":
            at += 1
        elif char == '"':
            quoted = not quoted
        elif not quoted and char == "(":
            depth += 1
        elif not quoted and char == ")":
            depth -= 1
            if depth == 0:
                return at == len(text) - 1
        at += 1
    return False


def _field(name: Any) -> str:
    if not isinstance(name, str) or not _FIELD.match(name):
        raise Untranslatable("the field name %r has characters a delete query cannot name"
                             % (name,))
    return name


def _quoted(text: Any) -> str:
    if not isinstance(text, str) or not text:
        raise Untranslatable("an empty phrase")
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"')


def _bound(value: Any) -> str:
    if isinstance(value, bool):
        raise Untranslatable("a range bound that is true or false")
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise Untranslatable("a range bound that is not a finite number")
        return repr(value)
    if not isinstance(value, str) or value == "":
        raise Untranslatable("an empty range bound")
    if value == "*" or value == "TO":
        return "\\" + value
    return "".join(char if _PLAIN.match(char) else "\\" + char for char in value)


def _range(name: str, bounds: Any) -> str:
    if not isinstance(bounds, dict) or not bounds or set(bounds) - {"gt", "gte", "lt", "lte"}:
        raise Untranslatable("a range without gt, gte, lt or lte")
    if ("gt" in bounds and "gte" in bounds) or ("lt" in bounds and "lte" in bounds):
        raise Untranslatable("a range with two lower or two upper bounds")
    opening, low = ("[", bounds["gte"]) if "gte" in bounds else \
        ("{", bounds["gt"]) if "gt" in bounds else ("[", None)
    closing, high = ("]", bounds["lte"]) if "lte" in bounds else \
        ("}", bounds["lt"]) if "lt" in bounds else ("]", None)
    return "%s:%s%s TO %s%s" % (name, opening, "*" if low is None else _bound(low),
                                "*" if high is None else _bound(high), closing)


def _clauses(value: Any) -> List[Any]:
    if isinstance(value, dict):
        return [value]
    return list(value or [])


def to_text(query: Any) -> str:
    """The query text for a query DSL node. Raises `Untranslatable`."""
    if not isinstance(query, dict) or len(query) != 1:
        raise Untranslatable("not a query: %r" % (query,))
    (kind, body), = query.items()
    if kind == "match_all":
        return "*"
    if kind == "match_phrase":
        (name, phrase), = body.items()
        if isinstance(phrase, dict):
            phrase = phrase.get("query")
        return "%s:%s" % (_field(name), _quoted(phrase))
    if kind == "term":
        (name, value), = body.items()
        if name != "_long" or not isinstance(value, str):
            raise Untranslatable("a term on %s" % name)
        return "_long:%s" % _quoted(value)
    if kind == "exists":
        return "%s:*" % _field(body.get("field"))
    if kind == "range":
        (name, bounds), = body.items()
        return _range(_field(name), bounds)
    if kind == "bool":
        return _bool(body)
    raise Untranslatable("a %s query" % kind)


def _bool(body: Dict[str, Any]) -> str:
    if set(body) - {"must", "filter", "should", "must_not", "minimum_should_match"}:
        raise Untranslatable("a bool query with %s" % ", ".join(sorted(body)))
    wanted = [to_text(item) for item in _clauses(body.get("must")) + _clauses(body.get("filter"))]
    should = [to_text(item) for item in _clauses(body.get("should"))]
    if should:
        if body.get("minimum_should_match", 1 if not wanted else 0) != 1:
            raise Untranslatable("optional clauses")
        wanted.append("(%s)" % " OR ".join(should) if len(should) > 1 else should[0])
    unwanted = [to_text(item) for item in _clauses(body.get("must_not"))]
    # A query of NOT clauses alone matches nothing in the engine; `*` gives it a base.
    wanted = [part for part in wanted if part != "*"] or ["*"]
    parts = wanted + ["NOT %s" % _group(part) for part in unwanted]
    return parts[0] if len(parts) == 1 else "(%s)" % " AND ".join(parts)


def _group(part: str) -> str:
    return part if part.startswith("(") and part.endswith(")") or " " not in part \
        else "(%s)" % part
