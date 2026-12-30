"""Compile a filter AST to Elasticsearch-style query DSL for Quickwit 0.9.3.

See docs/spec/query-language.md, sections 6, 7.2 and 7.3, and docs/spec/event-model.md,
section 6 (the engine forms that were checked against a live node).

Invariant
---------
`compile_engine_filter(node)` returns `EngineFilter(es_query, exact, notes)` such that:

- when `exact` is true, the engine query returns exactly the events that
  `compile_predicate(node)` accepts;
- when `exact` is false, it returns a superset of them, and the caller must pass every hit
  through the predicate.

"The events" are the events as the engine hands them back. They are what was ingested but
for one thing, measured on Quickwit 0.9.3: a string that the engine takes for a timestamp
comes back as that instant in UTC (see "Timestamps").

A `not` over an inexact child cannot be turned into a superset, so that branch is dropped
from the engine query (it matches everything) and the result is inexact. `notes` says in
plain words why a query is inexact.

How leaves are typed in the engine
----------------------------------
The predicate sees every leaf through its string form. The engine keeps strings as text
(tokens plus the stored value) but numbers and booleans as typed values, with no tokens.
So a term that a number could satisfy gets a numeric `range` beside the text form:
`f:200` also asks for numbers in [200, 201) and (-201, -200]; `f=200` for the number 200;
`f=5*` for the numeric ranges whose decimal form starts with 5. Where no engine form
exists the term falls back to `exists` and is inexact.

Index profiles (docs/spec/event-model.md, section 7)
----------------------------------------------------
`compile_engine_filter(node, caps)` takes the `IndexCaps` of the indexes to search. Without
tokens per field (`lean`, `compact`), `f:v` becomes the same term on `_all` and is inexact,
and the text half of `f=v` uses `_all` while the value column still decides, so it stays
exact. Without positions on `_all` (`compact`), a phrase becomes its tokens in any order
and is inexact. Value-column forms (`range`, `exists`) are the same on every profile
that keeps a value column for every field.

Fields without a value column (the `slim` profile, `IndexCaps.columns`)
-----------------------------------------------------------------------
Where the profile keeps value columns for some roots only, a field outside them has
nothing of its own in the index: no tokens and no column. Measured on Quickwit 0.9.3, a
`range` or a `match_phrase` on such a field is refused with 400 and `exists` finds
nothing. Every leaf is still an entry of `_all`, in the string form the predicate sees, so
a term on such a field is narrowed through `_all` and is never exact (`columnless`):
`f:v` and `f=v` ask for the tokens of `v`, a glob for the tokens its runs lie in, and a
set for the tokens of any of its values. A comparison, `exists`, a CIDR and a value that
is written like a number but not as a plain integer have no tokens to ask for: they match
every event and the row check decides. Nothing is asked of the field itself, and neither
`kinds` nor the value expansion is used for it (the engine cannot list its values).

Globs over the whole value
--------------------------
`f=*AccessKey*` is a test of the whole string, which no index answers. It is narrowed with
wildcard terms and then checked row by row. Each run of letters and digits in the glob
lies inside one token of a matching value, so the value has a token of the form `run*`,
`*run`, `*run*` or the run itself (`_glob_tokens`): `*AccessKey*` asks for `*accesskey*`,
`*svc-backup*` for `*svc` and `backup*`, `cre?teaccesskey` for `cre*` and `*teaccesskey`
(a `?` may stand for a character that separates tokens). A whole token and a `run*` are
found by a lookup, while a piece that starts with `*` makes the engine walk every term.
Of the pieces that start with `*` only the longest is sent. The narrow form (the default)
sends it beside the whole tokens and the `run*` pieces: `*0007.example.com` asks for
`example com` and `*0007`. The cheap form (`cheap=True`) leaves it out when the glob has a
whole token or a `run*` of `MIN_WILDCARD_RUN` characters or more (`*svc-snowflake-loader*`
asks for `snowflake` and `loader*`) and names it in `EngineFilter.dropped`; `execute`
uses it when a count shows that the candidates are few. The terms are asked of the field
where the profile keeps tokens per field, and of `_all` (with `exists` on the field)
where it does not; measured on Quickwit 0.9.3, `_all` answers a wildcard with a leading
`*` or a `?` where the field itself is refused. A token of 255 bytes or more is in no index;
a value with one is a long value, so the events `_long` names for the field are let
through. Runs of fewer than `MIN_WILDCARD_RUN` characters that are not whole tokens are
not used. Without a usable run, on an index without `_long`, or when the glob could match
a number or a boolean, the term is what it was: the whole tokens of the glob, or `exists`.
The value expansion below then lists the field's values among the candidates only.
A `:` term with wildcards over several tokens on `_all` asks for each token pattern.

Field kinds
-----------
`kinds` (from `Engine.field_types`) says which kinds of value each field holds in the
indexes and time range searched. Without it every kind is possible. With it the forms a
field cannot need are left out, and some terms that are otherwise checked after the
engine are exact: a field without numbers needs no numeric form (`f:200.0`, `f:007`,
`f=5*`, `f < abc`), a field without booleans none for `true` and `false`, and a field
without dates no date clause (below). A field of whole numbers alone answers `f:200`
from its value column, which makes the term exact on an index without tokens per field.

Timestamps
----------
Measured on Quickwit 0.9.3. A string leaf of a dynamic field in RFC 3339 form (a date, any
one character, a time with seconds, `Z`, `z` or `+hh:mm`) is kept as a date, not as text:

- it has no tokens in its field and no text comparison reaches it;
- it comes back, in the event and as a group key, as the instant in UTC with `Z` and
  without trailing zeros in the fraction (`2026-12-20t10:00:00.500+05:30` comes back as
  `2026-12-20T04:30:00.5Z`), so that is the string the predicate sees;
- it is kept in nanoseconds in 64 bits: a year before 1678 or after 2261 wraps around and
  comes back as some other instant inside that range;
- a `range` whose bounds are timestamps compares it as an instant, but only when the
  bounds are inside that range themselves: `0001-..` or `9999-..` find no date at all.

So when a field may hold dates, a term that a stored timestamp could satisfy also asks for
date values of the field with a `range`, and is checked after the engine: `f:2026`,
`f=2026*`, `f > 2026-01-01`, `f >= 400`. The range is as narrow as the term allows: the
second of a whole timestamp (`f=2026-12-20T10:00:00Z`), the year, month, hour, minute or
second that a prefix names (`f=2026-12-*`, `f:2026-12`, `f > 2026-12-20`), and otherwise
every date the engine can hold (`1677-09-22T00:00:00Z` to `2262-04-11T00:00:00Z`, the
widest bounds that were measured to work). Nothing is narrowed through `_all`: it holds
the tokens of the string as it was written, not as it comes back.

Value expansion
---------------
`values(field, narrowing)` lists the distinct strings of a field among the events an
engine query returns. A term that is not exact (`f:token` without tokens per field, a
glob over the whole value, CIDR membership, a wildcard over several tokens) on a field
that holds only text is then answered exactly: every listed value is tried with the
predicate's own test, and the term becomes its usual narrowing AND a `range` per value
that passed. Nothing is listed, and the term stays as it was, when the field may hold
anything but text, when there are too many values, or when the caller cannot rule out
strings of 255 bytes or more.

Known gaps (the engine cannot see these; they are data dependent and not detectable here)
-----------------------------------------------------------------------------------------
1. A string leaf of 255 bytes or more is in no value column. With `long_paths` the index
   has `_long`, the paths that hold such a string (and their parents): `exists` asks it
   and stays exact; prefixes and text comparisons let those events through and are
   inexact (`EngineFilter.long_fields` names the fields, so that `execute` can use the
   exact form when no event in range has one). What stays unseen: `f > 5` and the other
   comparisons with a number, which the predicate applies to a long string as text.
   Without `long_paths` every value-column form passes such leaves over.
2. A token of 255 bytes or more is not indexed. The predicate drops it and treats its
   neighbours as adjacent; the engine keeps the position gap, so a phrase that spans a
   dropped token is not found. A query value that itself holds such a token is compiled
   to a shorter phrase (or to the token's first 200-byte chunk in `_all`) and is inexact.
3. `_all` also holds the 200-byte chunks of tokens over 200 bytes. A bare one-token term
   that equals such a chunk (in practice the short tail chunk) returns that event although
   no leaf holds the token.
4. Float leaves match `:` terms through their integer part or their whole value. Digits
   that are the fraction or the exponent of a float (`f:5` and 12.5, `f:0` and 200.0) have
   no engine form: on a field that may hold floats such a term also asks `_all` and is
   checked after the engine. A field of whole numbers or text is not affected.
5. Boolean leaves: `f:true` and `f=true` rely on the engine reading the phrase "true" as a
   boolean. No `range` matches a boolean leaf (see 8).
6. `f in <set>` with a value like `200` also returns a float leaf 200.0, whose string form
   is "200.0".
7. Timestamps: see above. Not covered: a date value in the first or the last day of the
   engine's range (before `1677-09-22T00:00:00Z` or after `2262-04-11T00:00:00Z`), which
   only a year that wrapped around can produce; tighter bounds were not measured.
8. A comparison on a field that may hold booleans is checked after the engine whenever
   the text `true` or `false` satisfies it, which is how the predicate reads a boolean.
9. A comparison with a number that is not written as a plain integer (`f > 2.5`) keeps its
   text form to events that hold a string in the field. An event whose field holds both
   the neighbouring whole number and an unrelated string can be returned in error.
10. `_all` holds a timestamp as it was written and, since ingest adds it
   (`core.flatten.all_values`), in the engine's spelling as well; the event comes back
   in the engine's spelling only. A bare term and a term on a field glob are answered
   from `_all`: a timestamp written as `2026-12-20T10:00:00.500+05:30` is found by
   `20t04`, which the returned event shows, and also by `500` and by `05:30`, which it
   does not show. Events ingested before that change are found by the written spelling
   only.

Equality on a timestamp compares instants: `same_instant` puts the timestamp of a `=`,
`!=` or `in (...)` term on `_time` or on a dynamic field in the engine's spelling
(`engine_timestamp`) before the filter is compiled for the engine and for the row check,
so every RFC 3339 spelling of an instant finds the events at that instant. `_time=` asks
the engine for the events of that second and is then checked row by row.
"""

import datetime
import ipaddress
import math
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ..core.flatten import ALL_FIELD, LONG_FIELD, NOT_IN_ALL, stored_date
from ..engine.contract import has_column
from ..core.timeutil import TimeError, parse_rfc3339
from ..core.tokenize import MAX_TOKEN_BYTES, chunk_long_tokens, token_patterns
from . import ast
from .errors import QueryError
from .predicate import (_COMPARE, TIME_FIELDS, field_glob, parse_network, parse_number,
                        term_leaf_test, term_network)

__all__ = ["EngineFilter", "compile_engine_filter", "engine_timestamp", "same_instant", "MAX_IN_VALUES"]

#: Fields mapped with the `raw` tokenizer: one term per value, original case.
RAW_FIELDS = frozenset(("_type", "_id", "_file"))
#: Raw fields that also have a value column, so `range` and `exists` work on them.
RAW_FAST_FIELDS = frozenset(("_type",))
#: A `range` bound of 255 bytes or more makes Quickwit 0.9.3 panic (issue 7136), and
#: values that long are not in the value column anyway.
MAX_BOUND_BYTES = 254
MAX_IN_VALUES = 256
#: The most `range` clauses a term may become when it is replaced by the values that
#: satisfy it (see "Value expansion" above).
MAX_VALUE_RANGES = 64
#: The shortest part of a token that is searched with a wildcard on both or one side
#: (`*key*`). A shorter one is in nearly every event and narrows nothing.
MIN_WILDCARD_RUN = 3
_I64_MAX = 2 ** 63 - 1
_FLOAT_INT_LIMIT = 10 ** 15

_TOKEN = re.compile(r"[^\W_]+")
_DIGITS = re.compile(r"[0-9]+\Z")
_FLOAT_TOKEN = re.compile(r"[0-9]+e?\Z")
_CANON_INT = re.compile(r"-?(?:0|[1-9][0-9]*)\Z")
#: A token an RFC 3339 timestamp can hold: `2026`, `12`, `20t10`, `00z`. The engine writes
#: `T` between the date and the time; any letter is allowed here, which only errs wide.
_DATE_TOKEN = re.compile(r"[0-9]+(?:[^\W\d_][0-9]+|z)?\Z")
#: Values that may equal a date value as the engine writes it (wider than that form).
_DATE_LIKE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}.[0-9]{2}:[0-9]{2}(?::[0-9]{2})?"
                        r"(?:[.,][0-9]+)?\s?(?:[Zz]|[+-][0-9]{2}:?[0-9]{2})?\Z", re.DOTALL)
_NUMBER_CHARS = frozenset("0123456789.-+e")
#: The characters of a timestamp. A glob made of these alone can match one.
_DATE_CHARS = frozenset("0123456789-:.+TtZz")
#: Every date value of a field (and, harmlessly, the text between these two strings).
#: Measured: the engine keeps a date as nanoseconds in 64 bits, and a `range` bound outside
#: that range (`0001-01-01T00:00:00Z`, `9999-12-31T23:59:59Z`) finds no date value at all.
#: These are the widest bounds that were measured to work.
_ALL_DATES = {"gte": "1677-09-22T00:00:00Z", "lte": "2262-04-11T00:00:00Z"}
#: The years that lie wholly inside that range. A query value of another year gets no
#: window of its own: the engine would not read its bounds as timestamps.
_FIRST_YEAR, _LAST_YEAR = 1678, 2261
#: The start of a date value as the engine writes it: `2026`, `2026-12`, `2026-12-20T10`, ...
_DATE_PREFIX = re.compile(r"([0-9]{4})(?:-([0-9]{2})(?:-([0-9]{2})(?:T([0-9]{2})(?::([0-9]{2})"
                          r"(?::([0-9]{2}))?)?)?)?)?")
_PAIR = re.compile(r"[0-9]{2}\Z")
_DAY_HOUR = re.compile(r"([0-9]{2})t([0-9]{2})\Z")
_SECONDS = re.compile(r"([0-9]{2})z?\Z")
#: The kinds `field_types` reports that this compiler knows how the engine stores.
_KNOWN_KINDS = frozenset(("text", "int", "float", "bool", "date"))
_TEXT_ONLY = frozenset(("text",))
_INT_ONLY = frozenset(("int",))
_RANGE_KEY = {">": "gt", ">=": "gte", "<": "lt", "<=": "lte"}


@dataclass
class EngineFilter:
    """An engine query for a filter. See the module docstring for what `exact` promises."""

    es_query: Dict[str, Any]
    exact: bool
    notes: List[str] = field(default_factory=list)
    #: Fields for which the query asks `_long` (values of 255 bytes or more). When no event
    #: in range has one of them in `_long`, compiling without `long_paths` gives the same
    #: result and may be exact; `execute` uses that.
    long_fields: Tuple[str, ...] = ()
    #: Compiled with `cheap`: the pieces of globs that start with `*` and were left out
    #: because a cheaper piece narrows the same glob. Empty when nothing was left out,
    #: and always empty for the narrow form (the default), which sends them.
    dropped: Tuple[str, ...] = ()


class _Part(object):
    """One compiled node. `query` None means "matches every event"."""

    __slots__ = ("query", "exact", "long_only")

    def __init__(self, query: Optional[Dict[str, Any]], exact: bool):
        self.query = query
        self.exact = exact
        #: Not exact only because a string of 255 bytes or more may be in the field.
        self.long_only = False


# --------------------------------------------------------------------------- DSL builders


def _match_all() -> Dict[str, Any]:
    return {"match_all": {}}


def _match_none() -> Dict[str, Any]:
    return {"bool": {"must": [_match_all()], "must_not": [_match_all()]}}


#: `İ` (U+0130) is the one letter whose lower case is not a run of letters: it is `i`
#: and a combining dot above. A token is a run of letters and digits, so a lower-cased
#: token holds that pair only where the text had this letter.
_DOTTED_LOWER = "i\u0307"
_DOTTED_CAPITAL = "\u0130"


def _phrase(name: str, tokens: List[str]) -> Dict[str, Any]:
    """The phrase of these lower-cased tokens. An engine splits the text of a phrase into
    tokens before it lower cases them, as it does with a value, so each token has to be
    written as text that is read as that one token. Lower case is, except for `İ`: its
    dot would end the token, and the engine would look for `i` and the rest of the word,
    which no value holds. It is written as the letter, and the engine lower cases it."""
    return {"match_phrase": {name: " ".join(token.replace(_DOTTED_LOWER, _DOTTED_CAPITAL)
                                            for token in tokens)}}


def _range(name: str, bounds: Dict[str, Any]) -> Dict[str, Any]:
    return {"range": {name: bounds}}


def _exists(name: str) -> Dict[str, Any]:
    return {"exists": {"field": name}}


def _long_term(name: str) -> Dict[str, Any]:
    """Events where `name`, or a field below it, holds a string of 255 bytes or more."""
    return {"term": {LONG_FIELD: name}}


def _number_range(name: str, bounds: Dict[str, Any]) -> Dict[str, Any]:
    """A range with numeric bounds. Quickwit 0.9.3 reads a fractional bound on a column of
    whole numbers as its integer part and keeps the row at it (`gt 2.5` returns 2). A
    second range with the neighbouring whole numbers removes that row and changes nothing
    on a column that holds floats."""
    plain: Dict[str, Any] = {}
    whole: Dict[str, Any] = {}
    fractional = False
    for key, value in bounds.items():
        if isinstance(value, float) and math.isfinite(value):
            if value == int(value) and abs(value) < 2 ** 53:
                value = int(value)
            else:
                fractional = fractional or value != int(value)
        plain[key] = value
        if isinstance(value, float) and math.isfinite(value) and value != int(value):
            if key in ("gt", "gte"):
                whole["gt"] = int(math.floor(value))
            else:
                whole["lt"] = int(math.ceil(value))
        else:
            whole[key] = value
    if not fractional:
        return _range(name, plain)
    return _filter([_range(name, plain), _range(name, whole)])


def _dates_may_satisfy(op: str, text: str) -> bool:
    """Can a timestamp (a string that starts with a digit) satisfy `<it> <op> <text>`
    compared as text?"""
    first = text[0]
    if first > "9":
        return op in ("<", "<=")
    if first < "0":
        return op in (">", ">=")
    return True


def engine_timestamp(text: Any) -> Optional[str]:
    """The spelling in which the engine hands back a string that it keeps as a date: the
    instant in UTC with `Z`, no trailing zeros in the fraction and no fraction for a whole
    second. None for any other string. `2026-12-20t15:30:00.500+05:30` gives
    `2026-12-20T10:00:00.5Z`. An instant the engine's 64 bits of nanoseconds cannot hold
    wraps around as it does in the engine: `0001-01-01T00:00:00Z` gives the date in 1754
    that an event written with it shows. `_time` comes back in the same spelling.
    (`trailgrep.core.flatten.stored_date`, which ingest uses for `_all`.)

    Two timestamps name the same instant exactly when this gives the same text for both,
    so a query value is put in this spelling before it is compared with an event."""
    return stored_date(text) if isinstance(text, str) else None


def same_instant(node: Any) -> Any:
    """A filter in which every timestamp that is compared for equality is spelled as the
    engine spells it, so that `=`, `!=` and `in (...)` on `_time` and on a field that
    holds dates compare instants: any RFC 3339 spelling of an instant matches the events
    at that instant. The engine hands every date back in one spelling, and a string in
    another spelling cannot be in a dynamic field, so nothing else changes. `_type`, `_id`
    and `_file` keep strings as written and are left alone, and so are field globs."""
    if isinstance(node, (ast.And, ast.Or)):
        children = tuple(same_instant(child) for child in node.children)
        return node if all(a is b for a, b in zip(children, node.children)) \
            else type(node)(children)
    if isinstance(node, ast.Not):
        child = same_instant(node.child)
        return node if child is node.child else ast.Not(child)
    name = getattr(node, "field", None)
    if not isinstance(name, str) or "*" in name or name in RAW_FIELDS \
            or name == ALL_FIELD or name == "_index":
        return node
    if isinstance(node, ast.Term) and node.op in ("=", "!=") and isinstance(node.value, ast.Value):
        value = node.value
        if not value.quoted and ("*" in value.text or "?" in value.text):
            return node
        spelled = engine_timestamp(value.text)
        if spelled is None or spelled == value.text:
            return node
        return ast.Term(name, node.op, ast.Value(spelled, value.quoted))
    if isinstance(node, ast.InValues):
        values = tuple((engine_timestamp(value) or value) if isinstance(value, str) else value
                       for value in node.values)
        return node if values == tuple(node.values) else ast.InValues(name, values)
    return node


def _stamp(moment: datetime.datetime) -> str:
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % (moment.year, moment.month, moment.day,
                                                moment.hour, moment.minute, moment.second)


def _second_window(text: str) -> Optional[Dict[str, Any]]:
    """Range bounds for the second that holds the instant of an RFC 3339 value, in whole
    seconds in UTC. None when `text` is not one, or when its year is not one the engine
    can hold (then its bounds would not be read as timestamps)."""
    try:
        moment = parse_rfc3339(text.strip())
    except (TimeError, ValueError, OverflowError):
        return None
    if not _FIRST_YEAR <= moment.year <= _LAST_YEAR:
        return None
    low = moment.replace(microsecond=0, tzinfo=None)
    return {"gte": _stamp(low), "lt": _stamp(low + datetime.timedelta(seconds=1))}


def _prefix_window(prefix: str) -> Optional[Dict[str, Any]]:
    """Range bounds that hold every date value whose text, as the engine writes it
    (`2026-12-20T10:00:00.5Z`), starts with `prefix`: the year, month, day, hour, minute
    or second that the prefix names in full. None when it names no year the engine can
    hold. Text after the last full part is ignored, which only widens the window."""
    match = _DATE_PREFIX.match(prefix)
    if match is None:
        return None
    parts = [int(part) for part in match.groups() if part is not None]
    if not _FIRST_YEAR <= parts[0] <= _LAST_YEAR:
        return None
    try:
        low = datetime.datetime(*(parts + [1, 1, 0, 0, 0][len(parts) - 1:]))
    except ValueError:
        return None  # no such month, day or time: no date value starts like this
    if len(parts) == 1:
        high = datetime.datetime(parts[0] + 1, 1, 1)
    elif len(parts) == 2:
        high = datetime.datetime(parts[0] + parts[1] // 12, parts[1] % 12 + 1, 1)
    else:
        high = low + (datetime.timedelta(days=1), datetime.timedelta(hours=1),
                      datetime.timedelta(minutes=1), datetime.timedelta(seconds=1))[len(parts) - 3]
    return {"gte": _stamp(low), "lt": _stamp(high)}


def _phrase_window(tokens: List[str]) -> Optional[Dict[str, Any]]:
    """Range bounds for the date values that hold these tokens as a phrase, when the first
    token is a year. The tokens of a date value as the engine writes it are `2026`, `12`,
    `20t10`, `00`, `00z` (or `00`, `5z` with a fraction): four digits alone are the year."""
    if not tokens or not _DIGITS.match(tokens[0]) or len(tokens[0]) != 4:
        return None
    prefix = tokens[0]
    if len(tokens) > 1 and _PAIR.match(tokens[1]):
        prefix += "-" + tokens[1]
        day_hour = _DAY_HOUR.match(tokens[2]) if len(tokens) > 2 else None
        if day_hour is not None:
            prefix += "-%sT%s" % day_hour.groups()
            if len(tokens) > 3 and _PAIR.match(tokens[3]):
                prefix += ":" + tokens[3]
                seconds = _SECONDS.match(tokens[4]) if len(tokens) > 4 else None
                if seconds is not None:
                    prefix += ":" + seconds.group(1)
    return _prefix_window(prefix)


def _compare_window(op: str, text: str) -> Optional[Dict[str, Any]]:
    """Range bounds for the date values whose text, as the engine writes it, satisfies
    `<it> <op> <text>`: text order is time order as far as a prefix of full parts goes."""
    window = _prefix_window(text)
    if window is None:
        return None
    if op in (">", ">="):
        return {"gte": window["gte"], "lte": _ALL_DATES["lte"]}
    return {"gte": _ALL_DATES["gte"], "lt": window["lt"]}


def _value_ranges(name: str, values: List[str], test: Any) -> Optional[List[Dict[str, Any]]]:
    """`range` clauses for the values that pass `test`: one per value, or one per run of
    neighbours in the sorted list when there are many. None when even that is too many.
    A run is only right next to the narrowing the values were listed under."""
    ordered = sorted(set(values))
    passing = [value for value in ordered if test(value)]
    if len(passing) <= MAX_VALUE_RANGES:
        return [_range(name, {"gte": value, "lte": value}) for value in passing]
    wanted = set(passing)
    runs: List[Dict[str, Any]] = []
    first = last = None  # type: Optional[str]
    for value in ordered:
        if value in wanted:
            first = value if first is None else first
            last = value
        elif first is not None:
            runs.append(_range(name, {"gte": first, "lte": last}))
            first = None
    if first is not None:
        runs.append(_range(name, {"gte": first, "lte": last}))
    return runs if len(runs) <= MAX_VALUE_RANGES else None


def _should(queries: List[Dict[str, Any]]) -> Dict[str, Any]:
    if len(queries) == 1:
        return queries[0]
    return {"bool": {"should": queries, "minimum_should_match": 1}}


def _filter(queries: List[Dict[str, Any]]) -> Dict[str, Any]:
    if len(queries) == 1:
        return queries[0]
    return {"bool": {"filter": queries}}


def _next_prefix(prefix: str) -> Optional[str]:
    """The smallest string greater than every string that starts with `prefix`."""
    chars = list(prefix)
    while chars:
        code = ord(chars[-1])
        if code < 0x10FFFF:
            code += 1
            if 0xD800 <= code <= 0xDFFF:
                code = 0xE000
            chars[-1] = chr(code)
            return "".join(chars)
        chars.pop()
    return None


def _too_long(text: str) -> bool:
    return len(text) > 63 and len(text.encode("utf-8")) > MAX_BOUND_BYTES


def _split_tokens(text: str) -> Tuple[List[str], List[bool]]:
    """Lower-cased tokens of `text` and, for each, whether the engine drops it as too long."""
    tokens = [raw.lower() for raw in _TOKEN.findall(text)]
    dropped = [len(tok) > 63 and len(tok.encode("utf-8")) >= MAX_TOKEN_BYTES for tok in tokens]
    return tokens, dropped


def _longest_run(tokens: List[str], usable: List[bool]) -> List[str]:
    """The longest run of consecutive usable tokens (the first one on a tie)."""
    best: List[str] = []
    current: List[str] = []
    for token, ok in zip(tokens, usable):
        if ok:
            current.append(token)
            if len(current) > len(best):
                best = list(current)
        else:
            current = []
    return best


def _is_wild(value: ast.Value) -> bool:
    return not value.quoted and ("*" in value.text or "?" in value.text)


def _glob_regex(pattern: str) -> "re.Pattern":
    parts = []
    for run in re.split(r"([*?])", pattern):
        if run == "*":
            parts.append(".*")
        elif run == "?":
            parts.append(".")
        elif run:
            parts.append(re.escape(run))
    return re.compile("".join(parts), re.DOTALL)


def _rfc3339_seconds(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch)))


# --------------------------------------------------------------------------- compiler


class _Compiler(object):
    def __init__(self, caps: Any = None, kinds: Any = None, values: Any = None,
                 cheap: bool = False) -> None:
        self.notes: List[str] = []
        #: Leave out a piece of a glob that starts with `*` when a cheaper piece exists.
        self.cheap = cheap
        self.dropped: List[str] = []
        #: `{field: kinds}` from `field_types`, or None when the engine cannot say.
        self.kinds = kinds
        #: `values(field, narrowing)`: the distinct strings of a field, or None.
        self.values = values
        #: False on the `lean` and `compact` profiles: fields have value columns but no tokens.
        self.field_tokens = True if caps is None else bool(caps.field_tokens)
        #: False on the `compact` profile: `_all` keeps tokens without positions.
        self.all_positions = True if caps is None else bool(caps.all_positions)
        #: The index has `_long`, the paths of the fields that hold a string of 255 bytes
        #: or more. No value column holds such a string.
        self.long_paths = True if caps is None else bool(getattr(caps, "long_paths", True))
        #: The index capabilities, for `has_column`: on the `slim` profile only some
        #: roots keep a value column.
        self.caps = caps
        self.long_fields: List[str] = []

    def has_column(self, name: str) -> bool:
        """Does the field have a value column in every index searched?"""
        return has_column(self.caps, name)

    def long_term(self, name: str) -> Dict[str, Any]:
        if name not in self.long_fields:
            self.long_fields.append(name)
        return _long_term(name)

    # -- what a field holds ------------------------------------------------------

    def kinds_of(self, name: str) -> Optional[frozenset]:
        """The kinds of value `name` holds in the events searched; None when unknown. A
        field the engine did not list has no value there."""
        if self.kinds is None:
            return None
        found = self.kinds.get(name)
        if found is None:
            return frozenset()
        found = frozenset(found)
        return found if found <= _KNOWN_KINDS else None

    def may(self, name: str, *wanted: str) -> bool:
        """Can `name` hold a value of one of these kinds?"""
        found = self.kinds_of(name)
        return found is None or any(kind in found for kind in wanted)

    def numbers(self, name: str) -> bool:
        return self.may(name, "int", "float")

    def or_dates(self, name: str, part: _Part, window: Optional[Dict[str, Any]] = None) -> _Part:
        """`part` answers a term for text and numbers, and a date value of the field could
        satisfy the term too. The engine keeps such a value as a date: no tokens, and no
        text comparison reaches it. Add the date values of the field: those inside
        `window` when the term names one, else all of them. A window is wider than the
        term, so the result is checked after the engine."""
        why = "%s may hold timestamps, which the engine keeps as dates; checked after " \
              "the engine" % name
        if part.query is None:
            return self.inexact(None, why)
        return self.inexact(_should([part.query, _range(name, window or _ALL_DATES)]), why)

    def mark(self) -> Tuple[int, int]:
        return len(self.notes), len(self.long_fields)

    def settle(self, name: str, op: str, value: ast.Value, part: _Part,
               before: Tuple[int, int]) -> _Part:
        """Value expansion: an inexact term on a field that holds only text becomes exact
        when the engine can list the field's values among the events `part` returns. The
        values that pass the real test replace the term."""
        if part.exact or part.long_only or self.values is None:
            return part  # (the caller settles `long_only` with one count for all fields)
        found = self.kinds_of(name)
        if found is None or not found <= _TEXT_ONLY:
            return part
        test = term_leaf_test(name, op, value)
        if test(""):
            return part  # ASSUMED: an empty string may be missing from the value column
        listed = self.values(name, part.query)
        if listed is None:
            return part
        ranges = _value_ranges(name, listed, test)
        if ranges is None:
            return part
        del self.notes[before[0]:]  # the reasons the plain form was not exact are gone
        del self.long_fields[before[1]:]
        if not ranges:
            return _Part(_match_none(), True)
        narrowing = [part.query] if part.query is not None else []
        return _Part(_filter(narrowing + [_should(ranges)]), True)

    def column_form(self, name: str, query: Dict[str, Any]) -> _Part:
        """A form answered from the value column of `name` that a long string could also
        satisfy. With `_long`, events that hold one in the field are let through and the
        result is checked after the engine."""
        if not self.long_paths:
            return _Part(query, True)
        part = self.inexact(_should([query, self.long_term(name)]),
                            "values of 255 bytes or more in %s are checked after the engine" % name)
        part.long_only = True
        return part

    def tokens_query(self, name: str, tokens: List[str]) -> Dict[str, Any]:
        """The tokens in order inside one value of `name`, or the nearest thing the index
        profile can answer: without field tokens the same phrase on `_all`, and without
        positions every token on its own. Both replacements return a superset."""
        if name != ALL_FIELD and name not in RAW_FIELDS and not self.field_tokens:
            name = ALL_FIELD
        if name == ALL_FIELD and not self.all_positions and len(tokens) > 1:
            single: List[str] = []
            for token in tokens:
                if token not in single:
                    single.append(token)
            return _filter([_phrase(ALL_FIELD, [token]) for token in single])
        return _phrase(name, tokens)

    def through_all(self, name: str, value: ast.Value) -> _Part:
        """`name:value` on an index without field tokens: every leaf of the field is an
        entry of `_all`, so the same term over `_all` returns a superset."""
        part = self.contains(ALL_FIELD, value, typed=False, what="%s:" % name)
        query = part.query if part.query is not None else self.exists(name).query
        return self.inexact(query, "this index profile has no tokens per field; %s: is narrowed "
                                   "through _all and checked after the engine" % name)

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def token_may_be_typed(self, name: str, pattern: str) -> bool:
        """Can this one-token glob match a token of a number or of a boolean's string form,
        which the field may hold and which have no tokens in the engine?"""
        literal = pattern.replace("*", "").replace("?", "")
        if self.numbers(name) and set(literal) <= set("0123456789e"):
            return True
        if not self.may(name, "bool"):
            return False
        regex = _glob_regex(pattern)
        return regex.fullmatch("true") is not None or regex.fullmatch("false") is not None

    def glob_may_be_typed(self, name: str, pattern: str) -> bool:
        """Can this whole-value glob match the string form of a number or a boolean that
        the field may hold?"""
        literal = pattern.replace("*", "").replace("?", "")
        if self.numbers(name) and set(literal) <= _NUMBER_CHARS:
            return True
        if not self.may(name, "bool"):
            return False
        regex = _glob_regex(pattern)
        return regex.fullmatch("true") is not None or regex.fullmatch("false") is not None

    def inexact(self, query: Optional[Dict[str, Any]], why: str) -> _Part:
        self.note(why)
        return _Part(query, False)

    # -- boolean structure -------------------------------------------------------

    def compile(self, node: Any) -> _Part:
        if node is None or isinstance(node, ast.MatchAll):
            return _Part(None, True)
        if isinstance(node, ast.And):
            return self.compile_and(node)
        if isinstance(node, ast.Or):
            return self.compile_or(node)
        if isinstance(node, ast.Not):
            inner = self.compile(node.child)
            if not inner.exact:
                return self.inexact(None, "a `not` over a term the engine cannot answer exactly "
                                          "is checked after the engine")
            return _Part({"bool": {"must": [_match_all()],
                                   "must_not": [inner.query or _match_all()]}}, True)
        if isinstance(node, ast.Exists):
            return self.exists(node.field)
        if isinstance(node, ast.Term):
            return self.term(node)
        if isinstance(node, ast.InValues):
            return self.in_values(node)
        if isinstance(node, ast.InSet):
            raise QueryError("`%s in <table>` was not resolved to a list of values before "
                             "compiling for the engine" % node.field)
        raise QueryError("cannot compile %r: not a filter node" % (node,))

    def compile_and(self, node: ast.And) -> _Part:
        filters: List[Dict[str, Any]] = []
        must_not: List[Dict[str, Any]] = []
        exact = True
        for child in node.children:
            if isinstance(child, ast.Not):
                inner = self.compile(child.child)
                if inner.exact:
                    must_not.append(inner.query or _match_all())
                    continue
            part = self.compile(child)
            exact = exact and part.exact
            if part.query is not None:
                filters.append(part.query)
        if not must_not:
            if not filters:
                return _Part(None, exact)
            return _Part(_filter(filters), exact)
        body: Dict[str, Any] = {"must_not": must_not}
        if filters:
            body["filter"] = filters
        else:
            body["must"] = [_match_all()]
        return _Part({"bool": body}, exact)

    def compile_or(self, node: ast.Or) -> _Part:
        parts = [self.compile(child) for child in node.children]
        if not parts:
            return _Part(_match_none(), True)
        if any(part.query is None and part.exact for part in parts):
            return _Part(None, True)
        exact = all(part.exact for part in parts)
        if any(part.query is None for part in parts):
            return _Part(None, False)
        return _Part(_should([part.query for part in parts]), exact)

    # -- field classes -----------------------------------------------------------

    def exists(self, name: str) -> _Part:
        if "*" in name:
            return self.inexact(None, "field globs are checked after the engine")
        if name == ALL_FIELD or name == "_index":
            return _Part(None, False)
        if name in RAW_FIELDS and name not in RAW_FAST_FIELDS:
            return self.inexact(None, "%s has no value column; checked after the engine" % name)
        if name not in RAW_FIELDS and name not in TIME_FIELDS and not self.has_column(name):
            return self.inexact(None, _no_column(name))
        if self.long_paths and name not in RAW_FIELDS and name not in TIME_FIELDS:
            # True when a leaf exists at the path or below it, as the engine reads `exists`.
            return _Part(_should([_exists(name), self.long_term(name)]), True)
        return _Part(_exists(name), True)

    def exists_superset(self, name: str, why: str) -> _Part:
        part = self.exists(name)
        return self.inexact(part.query, why)

    def term(self, node: ast.Term) -> _Part:
        name, op, value = node.field, node.op, node.value
        if not isinstance(value, ast.Value):
            raise QueryError("a filter term needs a value, not %r" % (value,))
        if op == "!=":
            return self.compile(ast.Not(ast.Term(name, "=", value)))
        if op not in (":", "=") and op not in _RANGE_KEY:
            raise QueryError("unknown filter operator %r" % (op,))
        if name is None:
            if op != ":":
                raise QueryError("a term without a field cannot use the operator %s" % op)
            if not value.quoted and value.text == "*":
                return _Part(None, True)
            return self.contains(ALL_FIELD, value, typed=False, what="the search term")
        if not isinstance(name, str):
            raise QueryError("a field name must be text, not %r" % (name,))
        if "*" in name:
            return self.glob_field(name, op, value)
        if name == ALL_FIELD or name == "_index":
            return _Part(None, False)
        if name in TIME_FIELDS:
            return self.time_term(name, op, value)
        if name in RAW_FIELDS:
            return self.raw_term(name, op, value)
        if not self.has_column(name):
            return self.columnless(name, op, value)
        if op in _RANGE_KEY:
            part = self.compare(name, op, value.text)
            if value.text and _dates_may_satisfy(op, value.text) and self.may(name, "date"):
                return self.or_dates(name, part, _compare_window(op, value.text))
            return part
        before = self.mark()
        network = _ip_network(value)
        if network is not None:
            return self.settle(name, op, value, self.cidr(name, network), before)
        if op == ":":
            if _is_wild(value) and value.text == "*":
                return self.exists(name)
            if not self.field_tokens:
                whole = self.whole_number_token(name, value)
                if whole is not None:
                    return whole
                # `_all` has the tokens of every leaf as it was written. A date value comes
                # back in another spelling, so it is asked for by its instant as well.
                part = self.through_all(name, value)
            else:
                part = self.contains(name, value, typed=True, what="%s:" % name)
            run = _date_run(value)
            if run is not None and self.may(name, "date"):
                return self.or_dates(name, part, None if _is_wild(value) else _phrase_window(run))
            return self.settle(name, op, value, part, before)
        if _is_wild(value):
            if value.text.strip("*") == "":
                return self.exists(name)
            part = self.glob_equals(name, value.text)
            literal = value.text.replace("*", "").replace("?", "")
            # A timestamp starts with a digit and is made of `_DATE_CHARS`, but for the one
            # character between the date and the time.
            if sum(1 for char in literal if char not in _DATE_CHARS) <= 1 \
                    and value.text[0] in "0123456789*?" and self.may(name, "date"):
                return self.or_dates(name, part, _prefix_window(re.split(r"[*?]", value.text)[0]))
            return self.settle(name, op, value, part, before)
        return self.equals_term(name, value.text, numeric=True)

    def whole_number_token(self, name: str, value: ast.Value) -> Optional[_Part]:
        """`name:200` on an index without tokens per field, when the field holds whole
        numbers and nothing else: the only token of such a leaf is its digits, so the term
        is the numbers 200 and -200, answered from the value column. None when the field
        or the value is of another kind."""
        if self.kinds_of(name) != _INT_ONLY or _is_wild(value):
            return None
        tokens, dropped = _split_tokens(value.text)
        if len(tokens) != 1 or any(dropped) or not _DIGITS.match(tokens[0]):
            return None
        token = tokens[0]
        if len(token) > 1 and token[0] == "0":
            query = _match_none()  # no whole number is written with a leading zero
        else:
            number = int(token)
            if number > _I64_MAX:
                return None
            forms = [_range(name, {"gte": number, "lte": number})]
            if number:
                forms.append(_range(name, {"gte": -number, "lte": -number}))
            query = _should(forms)
        return self.column_form(name, query)

    def equals_term(self, name: str, text: str, numeric: bool) -> _Part:
        """`equals`, plus the date value a text in timestamp form may be stored as."""
        part = self.equals(name, text, numeric)
        if _DATE_LIKE.match(text.strip()) and self.may(name, "date"):
            return self.or_dates(name, part, _second_window(text))
        return part

    # -- `:` ---------------------------------------------------------------------

    def contains(self, name: str, value: ast.Value, typed: bool, what: str) -> _Part:
        if _is_wild(value):
            return self.wild_contains(name, value.text, typed, what)
        tokens, dropped = _split_tokens(value.text)
        kept = [tok for tok, gone in zip(tokens, dropped) if not gone]
        if not kept:
            if not tokens:
                raise QueryError("%s has no searchable token in %r; use = to compare the "
                                 "whole value" % (what, value.text))
            # Only tokens the engine cannot index. Their first 200-byte chunk is in `_all`.
            raw = _TOKEN.findall(value.text)[0]
            chunk = chunk_long_tokens(raw)[0].lower()
            return self.inexact({"match_phrase": {ALL_FIELD: chunk}},
                                "a token of 255 bytes or more is searched by its first 200 bytes")
        if any(dropped):
            run = _longest_run(tokens, [not gone for gone in dropped])
            part = self.phrase(name, run, typed)
            return self.inexact(part.query, "a token of 255 bytes or more is not searchable; the "
                                            "rest of the phrase is checked after the engine")
        return self.phrase(name, tokens, typed)

    def phrase(self, name: str, tokens: List[str], typed: bool) -> _Part:
        """Tokens in order inside one leaf. `typed` adds the numbers that have these tokens."""
        query = self.tokens_query(name, tokens)
        if name == ALL_FIELD and not self.all_positions and len(tokens) > 1:
            return self.inexact(query, "this index profile keeps no token positions; a phrase "
                                       "is checked after the engine")
        ints, floats = self.may(name, "int"), self.may(name, "float")
        if not typed or not (ints or floats):
            return _Part(query, True)  # no number in the field: the tokens are all there is
        digits = [bool(_DIGITS.match(token)) for token in tokens]
        part = self.number_phrase(name, tokens, digits, query, ints, floats)
        if floats and all(_FLOAT_TOKEN.match(token) for token in tokens) \
                and (len(tokens) == 1 or not all(digits)):
            # The string form of a float has these digits after the point (`5` in 12.5,
            # `0` in 200.0) or in an exponent; no range says so. `_all` has that string.
            anywhere = _filter([_exists(name), self.tokens_query(ALL_FIELD, tokens)])
            return self.inexact(_should([part.query, anywhere]),
                                "digits may be the fraction of a number in %s; checked after "
                                "the engine" % name)
        return part

    def number_phrase(self, name: str, tokens: List[str], digits: List[bool],
                      query: Dict[str, Any], ints: bool, floats: bool) -> _Part:
        """The phrase plus the numbers whose whole or integer part has these tokens."""
        if len(tokens) == 1 and digits[0]:
            token = tokens[0]
            forms = [query]
            if len(token) > 1 and token[0] == "0":
                return self.inexact(_should(forms), "digits with leading zeros may also match numbers")
            number = int(token)
            if number > _I64_MAX:
                return _Part(_should(forms), True)
            if number == 0:
                zero = _should(forms + [_range(name, {"gt": -1, "lt": 1})])
                if not floats:
                    return _Part(zero, True)
                return self.inexact(zero, "0 may also match small fractions")
            if number >= _FLOAT_INT_LIMIT:
                return _Part(_should(forms + [_range(name, {"gte": number, "lte": number}),
                                              _range(name, {"gte": -number, "lte": -number})]), True)
            return _Part(_should(forms + [_range(name, {"gte": number, "lt": number + 1}),
                                          _range(name, {"gt": -(number + 1), "lte": -number})]), True)
        if len(tokens) == 1 and re.match(r"[0-9]+e[0-9]+\Z", tokens[0]):
            return self.inexact(query, "a value like 1e3 may also match numbers")
        if len(tokens) == 2 and all(digits):
            text = tokens[0] + "." + tokens[1]
            number = float(text)
            if repr(number) == text:
                forms = [query, _number_range(name, {"gte": number, "lte": number}),
                         _number_range(name, {"gte": -number, "lte": -number})]
                if number.is_integer() and ints:
                    return self.inexact(_should(forms), "a value like 200.0 may also match the "
                                                        "integer")
                return _Part(_should(forms), True)
        return _Part(query, True)

    def wild_contains(self, name: str, text: str, typed: bool, what: str) -> _Part:
        patterns = token_patterns(text)
        if not patterns:
            raise QueryError("%s has no searchable token in %r; use = to compare the "
                             "whole value" % (what, text))
        fallback = self.exists(name).query if typed else None
        if len(patterns) == 1:
            pattern = patterns[0]
            if pattern.strip("*") == "":
                return self.inexact(fallback, "`*` as a token pattern is checked after the engine")
            if _too_long(pattern):
                return self.inexact(fallback, "a pattern of 255 bytes or more is not searchable")
            if typed and self.token_may_be_typed(name, pattern):
                return self.inexact(fallback, "a wildcard that can match a number is checked "
                                              "after the engine")
            return _Part({"wildcard": {name: {"value": pattern, "case_insensitive": True}}}, True)
        why = "the engine has no wildcard across several tokens"
        plain = ["*" not in pat and "?" not in pat and not _too_long(pat) for pat in patterns]
        run = _longest_run(patterns, plain)
        if name == ALL_FIELD:
            # Each pattern matches one token of the leaf, and `_all` has every token: the
            # events that hold a token for each pattern are a superset, in any order.
            wild = [pat for pat, whole in zip(patterns, plain)
                    if not whole and not _too_long(pat) and _literal_length(pat) >= MIN_WILDCARD_RUN]
            # A pattern that starts with a wildcard costs a walk over every term: only the
            # longest one is ever asked for, and the cheap form leaves it out beside a
            # plain token or a pattern that starts with a letter or a digit.
            starts = [pat for pat in wild if pat[0] not in "*?"]
            behind = [pat for pat in wild if pat[0] in "*?"]
            longest = [max(behind, key=_literal_length)] if behind else []
            if self.cheap and longest and (starts or any(len(token) >= MIN_WILDCARD_RUN for token in run)):
                self.dropped.extend(pat for pat in longest if pat not in self.dropped)
                longest = []
            wild = starts + longest
            if wild:
                each = [_wildcard(ALL_FIELD, pat) for index, pat in enumerate(wild)
                        if pat not in wild[:index]]
                return self.inexact(_filter(([self.tokens_query(name, run)] if run else []) + each),
                                    "wildcards across several tokens are narrowed through _all "
                                    "one token at a time and then checked row by row")
        if not run or (typed and self.numbers(name)
                       and all(_FLOAT_TOKEN.match(tok) for tok in run)):
            return self.inexact(fallback, why)
        return self.inexact(self.tokens_query(name, run), why)

    # -- `=` ---------------------------------------------------------------------

    def equals(self, name: str, text: str, numeric: bool) -> _Part:
        """The string form of a leaf equals `text`. With `numeric`, a number leaf also
        matches when it equals `text` as a number (the `=` operator); without it only string
        forms count (set membership)."""
        if text == "":
            return self.inexact(None, "an empty value is checked after the engine")
        tokens, dropped = _split_tokens(text)
        if _too_long(text):
            run = _longest_run(tokens, [not gone for gone in dropped])
            return self.inexact(self.tokens_query(name, run) if run else None,
                                "a value of 255 bytes or more cannot be compared in the engine")
        value_range = _range(name, {"gte": text, "lte": text})
        number = parse_number(text)
        numbers = self.numbers(name)
        if number is not None and numbers and not _CANON_INT.match(text):
            # The engine also reads these string bounds as numbers; see `compare`.
            value_range = _filter([value_range, _range(name, {"gte": ""})])
        text_form = _filter([self.tokens_query(name, tokens), value_range]) if tokens else value_range
        if text in ("true", "false") and self.may(name, "bool"):
            return self.inexact(self.tokens_query(name, [text]),
                                "true and false may be booleans or text; checked after the engine")
        if number is None or not numbers:
            return _Part(text_form, True)
        if isinstance(number, float) and not math.isfinite(number):
            return self.exists_superset(name, "a number too large to compare in the engine")
        bound = _json_number(number)
        number_form = _number_range(name, {"gte": bound, "lte": bound})
        if numeric:
            return _Part(_should([number_form, text_form]), True)
        if isinstance(number, int):
            if str(number) == text:
                return _Part(_should([text_form, number_form]), True)
        elif repr(number) == text:
            if not number.is_integer():
                return _Part(_should([text_form, number_form]), True)
            return self.inexact(_should([text_form, number_form]),
                                "a value like 200.0 may also match the integer")
        return self.inexact(text_form, "a value written like a number may also match numbers")

    def glob_equals(self, name: str, pattern: str) -> _Part:
        body = pattern[:-1]
        if pattern.endswith("*") and "*" not in body and "?" not in body:
            return self.prefix(name, body)
        why = "a glob over the whole value is checked after the engine"
        if self.glob_may_be_typed(name, pattern):
            return self.exists_superset(name, why)
        tokens, wildcards = _glob_tokens(pattern)
        if wildcards and self.long_paths:
            return self.narrowed_glob(name, pattern, tokens, wildcards)
        run = _glob_run(pattern)
        if run:
            return self.inexact(self.tokens_query(name, run), why)
        return self.exists_superset(name, why)

    def narrowed_glob(self, name: str, pattern: str, tokens: List[str],
                      wildcards: List[str]) -> _Part:
        """A glob over the whole value, narrowed to the events that can hold such a value.

        A value the glob matches holds each literal run of the glob inside one of its
        tokens (`_glob_tokens`), and every token of up to 254 bytes is in the index: in
        the field where the profile keeps tokens per field, else in `_all`, where the
        field's leaves are entries like every other leaf. So the events that hold all of
        those tokens are a superset of the matches. A token of 255 bytes or more is in no
        index, but a value with one is a long value, which `_long` names: those events
        are let through. The row check then decides, as before.

        Not every piece is asked for. A whole token and the start of one (`run*`) are
        found by a lookup; a piece that starts with `*` makes the engine walk every term
        of the field (measured on Quickwit 0.9.3: 2 to 3 seconds on a cold index of
        20 GB). Of the pieces that start with `*` only the longest is ever sent (the
        first one on a tie). The narrow form sends it beside the whole tokens and the
        `run*` pieces. The cheap form leaves it out when the glob gives a whole token or
        a `run*` of `MIN_WILDCARD_RUN` characters or more, and says so in `dropped`: it
        is for a caller that has counted the candidates and found them few."""
        target = name if self.field_tokens else ALL_FIELD
        starts = [glob for glob in wildcards if not glob.startswith("*")]
        behind = [glob for glob in wildcards if glob.startswith("*")]
        longest = [max(behind, key=_literal_length)] if behind else []
        if self.cheap and longest and (starts or any(len(token) >= MIN_WILDCARD_RUN for token in tokens)):
            self.dropped.extend(glob for glob in longest if glob not in self.dropped)
            longest = []
        wildcards = starts + longest
        queries: List[Dict[str, Any]] = []
        if target == ALL_FIELD and self.has_column(name):
            queries.append(_exists(name))  # `_all` says nothing about which field it was
        run = _glob_run(pattern)
        if not all(token in tokens for token in run):
            run = []
        if run:
            queries.append(self.tokens_query(name, run))
        queries.extend(_phrase(target, [token]) for token in tokens if token not in run)
        queries.extend(_wildcard(target, glob) for glob in wildcards)
        where = "_all" if target == ALL_FIELD else "the tokens of %s" % name
        return self.inexact(
            _should([_filter(queries), self.long_term(name)]),
            "a glob over the whole value: the candidates for %s=%s are narrowed through %s "
            "(%s) and then checked row by row" % (name, pattern, where,
                                                  " and ".join(tokens + wildcards)))

    def prefix(self, name: str, prefix: str) -> _Part:
        upper = _next_prefix(prefix)
        if upper is None or _too_long(prefix) or _too_long(upper):
            return self.inexact(None, "a prefix of 255 bytes or more cannot be compared in "
                                      "the engine")
        text_form = _range(name, {"gte": prefix, "lt": upper})
        if self.may(name, "bool") and ("true".startswith(prefix) or "false".startswith(prefix)):
            return self.exists_superset(name, "a prefix of true or false may match booleans")
        if not self.numbers(name):
            return self.column_form(name, text_form)  # text is all the field holds
        if prefix[0] not in "-0123456789" or not set(prefix) <= _NUMBER_CHARS:
            if parse_number(upper) is not None:
                return self.exists_superset(name, "a prefix next to a number is checked after "
                                                  "the engine")
            return self.column_form(name, text_form)
        if _DIGITS.match(prefix) and prefix[0] != "0":
            return self.column_form(name, _should([text_form] + _digit_prefix_ranges(name, int(prefix))))
        return self.exists_superset(name, "a prefix that a number can start with is checked "
                                          "after the engine")

    # -- comparisons, networks ---------------------------------------------------

    def compare(self, name: str, op: str, text: str) -> _Part:
        key = _RANGE_KEY[op]
        if text == "" or _too_long(text):
            return self.exists_superset(name, "a comparison with an empty or very long value "
                                              "is checked after the engine")
        text_form = _range(name, {key: text})
        number = parse_number(text)
        if self.may(name, "bool") and (_COMPARE[op]("true", text) or _COMPARE[op]("false", text)):
            # The predicate compares a boolean as the text `true` or `false`; no range does.
            return self.exists_superset(name, "a boolean compares as the text true or false; "
                                              "checked after the engine")
        if not self.numbers(name):
            return self.column_form(name, text_form)  # no number in the field: text against text
        if number is not None:
            if isinstance(number, float) and not math.isfinite(number):
                return self.exists_superset(name, "a number too large to compare in the engine")
            if not _CANON_INT.match(text):
                # The engine also reads a string bound as a number. Unless it is a plain
                # integer, keep the string form to events that hold a string in the field,
                # so that a fractional bound cannot add a row of a whole-number column.
                text_form = _filter([text_form, _range(name, {"gte": ""})])
            # A string of 255 bytes or more compares with the number as text in the
            # predicate and is not found here; numeric comparisons stay exact regardless.
            return _Part(_should([_number_range(name, {key: _json_number(number)}), text_form]), True)
        if _numbers_may_satisfy(op, text):
            return self.exists_superset(name, "numbers compare with %r as text; checked after "
                                              "the engine" % (text,))
        return self.column_form(name, text_form)

    def cidr(self, name: str, network: Any) -> _Part:
        why = "CIDR membership is checked after the engine"
        if network.version == 4 and network.prefixlen >= 8:
            octets = str(network.network_address).split(".")
            whole = network.prefixlen // 8
            if whole == 4:
                address = ".".join(octets)
                return self.inexact(_range(name, {"gte": address, "lte": address}), why)
            prefix = ".".join(octets[:whole]) + "."
            return self.inexact(_range(name, {"gte": prefix, "lt": _next_prefix(prefix)}), why)
        return self.exists_superset(name, why)

    # -- fields without a value column -------------------------------------------

    def columnless(self, name: str, op: str, value: ast.Value) -> _Part:
        """A term on a field that has neither tokens nor a value column of its own (see
        the module docstring). Its leaves are entries of `_all`, so the tokens the term
        needs are asked of `_all`; the result is a superset and is checked row by row.
        A term that needs no token matches every event."""
        if op in _RANGE_KEY:
            return self.inexact(None, _no_column(name))
        network = _ip_network(value)
        if network is not None:
            # An IPv4 address inside the network starts with its whole octets, and each
            # octet is a token of the address.
            whole = network.prefixlen // 8 if network.version == 4 else 0
            if not whole:
                return self.inexact(None, _no_column(name))
            octets = str(network.network_address).split(".")[:whole]
            return self.inexact(self.tokens_query(ALL_FIELD, octets), _through_all(name))
        wild = _is_wild(value)
        if wild and value.text.strip("*") == "" and (op == "=" or value.text == "*"):
            return self.inexact(None, _no_column(name))  # `exists`
        if op == ":":
            if not wild and not _split_tokens(value.text)[0]:
                raise QueryError("%s: has no searchable token in %r; use = to compare the "
                                 "whole value" % (name, value.text))
            query = self.contains(ALL_FIELD, value, typed=False, what="%s:" % name).query
        elif wild:
            query = self.all_glob(name, value.text)
        else:
            query = self.all_equals(value.text, numeric=True)
        if query is None:
            return self.inexact(None, _no_column(name))
        return self.inexact(query, _through_all(name))

    def all_equals(self, text: str, numeric: bool) -> Optional[Dict[str, Any]]:
        """The events that can hold a leaf whose string form is `text`, asked of `_all`:
        the tokens of `text`, which such a leaf has in that order. None when nothing can
        be asked. With `numeric` a number leaf also matches by its value, in whatever
        way it was written (`200.0` finds 200), so only a plain whole number that a
        float writes the same way is narrowed: its digits are a token of every form."""
        tokens, dropped = _split_tokens(text)
        if not tokens:
            return None
        if numeric and parse_number(text) is not None:
            if not _CANON_INT.match(text) or len(tokens[0]) > 15:
                return None
            return self.tokens_query(ALL_FIELD, tokens[:1])
        run = _longest_run(tokens, [not gone for gone in dropped])
        return self.tokens_query(ALL_FIELD, run) if run else None

    def all_glob(self, name: str, pattern: str) -> Optional[Dict[str, Any]]:
        """The events that can hold a leaf the whole-value glob matches, asked of `_all`
        (`narrowed_glob`, which lets the events with a long value in the field through).
        `_all` has numbers and booleans in their string form, so a glob that can match
        one is narrowed like any other. None when the glob gives no usable token."""
        tokens, wildcards = _glob_tokens(pattern)
        if wildcards and self.long_paths:
            return self.narrowed_glob(name, pattern, tokens, wildcards).query
        run = _glob_run(pattern)
        return self.tokens_query(ALL_FIELD, run) if run else None

    # -- reserved fields ---------------------------------------------------------

    def raw_term(self, name: str, op: str, value: ast.Value) -> _Part:
        """`_type`, `_id`, `_file`: one untokenised, case-sensitive term per value."""
        text = value.text
        fast = name in RAW_FAST_FIELDS
        why = "%s is stored as one untokenised value; checked after the engine" % name
        if op in _RANGE_KEY:
            if fast and text != "" and not _too_long(text):
                return _Part(_range(name, {_RANGE_KEY[op]: text}), True)
            return self.inexact(None, why)
        if _ip_network(value) is not None:
            return self.inexact(None, why)
        wild = _is_wild(value)
        if op == ":":
            if wild and text == "*":
                return self.exists(name)
            if wild:
                patterns = token_patterns(text)
            else:
                tokens, dropped = _split_tokens(text)
                patterns = [] if any(dropped) else tokens
                if not tokens:
                    raise QueryError("%s: has no searchable token in %r; use = to compare the "
                                     "whole value" % (name, text))
            pieces = [pat for pat in patterns if pat.strip("*") != ""]
            if not pieces or not all(pat.isascii() for pat in pieces) \
                    or sum(len(pat) for pat in pieces) > 200:
                return self.inexact(None, why)
            glob = re.sub(r"\*+", "*", "*" + "*".join(pieces) + "*")
            return self.inexact({"wildcard": {name: {"value": glob, "case_insensitive": True}}},
                                why)
        if wild:
            if text.strip("*") == "":
                return self.exists(name)
            body = text[:-1]
            upper = _next_prefix(body)
            if fast and text.endswith("*") and "*" not in body and "?" not in body \
                    and upper is not None and not _too_long(body) and not _too_long(upper):
                return _Part(_range(name, {"gte": body, "lt": upper}), True)
            return self.inexact(None, why)
        if text == "" or _too_long(text):
            return self.inexact(None, why)
        return _Part({"term": {name: text}}, True)

    def time_term(self, name: str, op: str, value: ast.Value) -> _Part:
        """`_time` and `_ingest_time` compare as instants. Only `gte` and `lt` on a whole
        second are used, so the result does not depend on the engine's precision."""
        why = "%s is compared as a time; checked after the engine" % name
        if op not in _RANGE_KEY:
            if _is_wild(value) and value.text.strip("*") == "" and (op == "=" or value.text == "*"):
                return self.exists(name)
            # `=` on a timestamp: the events of its second, then the row check.
            window = _second_window(value.text) if op == "=" and not _is_wild(value) \
                and engine_timestamp(value.text) is not None else None
            return self.inexact(_range(name, window) if window else None, why)
        try:
            moment = parse_rfc3339(value.text)
        except (TimeError, ValueError, OverflowError):
            return self.inexact(None, why)
        import calendar
        seconds = calendar.timegm(moment.utctimetuple())
        whole = moment.microsecond == 0
        if op == ">=" and whole:
            return _Part(_range(name, {"gte": _rfc3339_seconds(seconds)}), True)
        if op == "<" and whole:
            return _Part(_range(name, {"lt": _rfc3339_seconds(seconds)}), True)
        if op in (">", ">="):
            return self.inexact(_range(name, {"gte": _rfc3339_seconds(seconds)}), why)
        return self.inexact(_range(name, {"lt": _rfc3339_seconds(seconds + 1)}), why)

    def glob_field(self, name: str, op: str, value: ast.Value) -> _Part:
        """A field glob is never exact. A `:` term becomes a phrase on `_all`."""
        self.note("field globs are checked after the engine")
        if op != ":" or _ip_network(value) is not None:
            return _Part(None, False)
        matches = field_glob(name).fullmatch
        if any(matches(reserved) for reserved in NOT_IN_ALL):
            return _Part(None, False)  # those leaves are not in `_all`
        if _is_wild(value):
            if value.text == "*":
                return _Part(None, False)
            patterns = token_patterns(value.text)
            usable = ["*" not in pat and "?" not in pat and not _too_long(pat) for pat in patterns]
        else:
            patterns, dropped = _split_tokens(value.text)
            usable = [not gone for gone in dropped]
        if not patterns:
            raise QueryError("%s: has no searchable token in %r; use = to compare the whole "
                             "value" % (name, value.text))
        run = _longest_run(patterns, usable)
        return _Part(self.tokens_query(ALL_FIELD, run) if run else None, False)

    # -- sets --------------------------------------------------------------------

    def in_values(self, node: ast.InValues) -> _Part:
        name = node.field
        if not isinstance(name, str):
            raise QueryError("a field name must be text, not %r" % (name,))
        values: List[str] = []
        seen = set()
        for value in node.values:
            text = value if isinstance(value, str) else _leaf_text(value)
            if text not in seen:
                seen.add(text)
                values.append(text)
        if "*" in name:
            return self.inexact(None, "field globs are checked after the engine")
        if name == ALL_FIELD or name == "_index":
            return _Part(None, False)
        if not values:
            return _Part(_match_none(), True)
        has_network = any(parse_network(text) is not None for text in values)
        if name in TIME_FIELDS:
            windows = [_second_window(text) if engine_timestamp(text) is not None else None
                       for text in values]
            narrowed = _should([_range(name, window) for window in windows]) \
                if all(windows) and len(windows) <= MAX_IN_VALUES else None
            return self.inexact(narrowed, "%s in a set is checked after the engine" % name)
        if name in RAW_FIELDS:
            if has_network or len(values) > MAX_IN_VALUES \
                    or any(text == "" or _too_long(text) for text in values):
                return self.inexact(None, "%s in this set is checked after the engine" % name)
            return _Part(_should([{"term": {name: text}} for text in values]), True)
        if not self.has_column(name):
            if has_network or len(values) > MAX_IN_VALUES:
                return self.inexact(None, _no_column(name))
            narrowed = [self.all_equals(text, numeric=False) for text in values]
            if any(query is None for query in narrowed):
                return self.inexact(None, _no_column(name))
            return self.inexact(_should(narrowed), _through_all(name))
        if has_network:
            return self.exists_superset(name, "a set with CIDR values is checked after the engine")
        if len(values) > MAX_IN_VALUES:
            return self.exists_superset(name, "a set of more than %d values is checked after "
                                              "the engine" % MAX_IN_VALUES)
        parts = [self.equals_term(name, text, numeric=False) for text in values]
        if any(part.query is None for part in parts):
            return _Part(None, False)
        return _Part(_should([part.query for part in parts]), all(part.exact for part in parts))


# --------------------------------------------------------------------------- helpers


def _no_column(name: str) -> str:
    return "%s has no value column on this index profile; checked after the engine" % name


def _through_all(name: str) -> str:
    return ("%s has no value column on this index profile; the term is narrowed through "
            "_all and checked after the engine" % name)


def _leaf_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return repr(value)
    return str(value)


def _json_number(number: Any) -> Any:
    if isinstance(number, int) and abs(number) > _I64_MAX:
        return float(number)
    if isinstance(number, float) and math.isfinite(number) and number == int(number) \
            and abs(number) < 2 ** 53:
        return int(number)  # a whole bound is sent as an integer: right on every column
    return number


def _ip_network(value: ast.Value) -> Any:
    """The network an unquoted value in CIDR form names (as the predicate reads it), else
    None. A quoted value is the literal text."""
    if term_network(value) is None:
        return None
    return ipaddress.ip_network(value.text.strip(), strict=False)


def _date_run(value: ast.Value) -> Optional[List[str]]:
    """For a `:` term: None when no timestamp can hold its tokens; else the tokens (for a
    term with wildcards, its longest run of plain tokens, which may be empty)."""
    if _is_wild(value):
        patterns = token_patterns(value.text)
        # A token of a timestamp is digits with at most one letter (`20t10`, `00z`).
        if not all(sum(1 for char in pattern if char not in "0123456789*?") <= 1
                   for pattern in patterns):
            return None
        plain = ["*" not in pat and "?" not in pat and not _too_long(pat) for pat in patterns]
        return _longest_run(patterns, plain)
    tokens, dropped = _split_tokens(value.text)
    if not tokens or any(dropped) or not all(_DATE_TOKEN.match(token) for token in tokens):
        return None
    return tokens


def _numbers_may_satisfy(op: str, text: str) -> bool:
    """Can the string form of a number (it starts with `-` or a digit) satisfy
    `<form> <op> <text>` compared as text?"""
    first = text[0]
    if first > "9":
        return op in ("<", "<=")
    if first < "-":
        return op in (">", ">=")
    return True


def _digit_prefix_ranges(name: str, prefix: int) -> List[Dict[str, Any]]:
    """Numeric ranges holding the non-negative numbers whose decimal form starts with
    the digits of `prefix`: [5, 6), [50, 60), [500, 600), ..."""
    out = []
    scale = 1
    while prefix * scale <= 10 ** 18:
        out.append(_range(name, {"gte": prefix * scale, "lt": (prefix + 1) * scale}))
        scale *= 10
    return out


def _wildcard(name: str, glob: str) -> Dict[str, Any]:
    return {"wildcard": {name: {"value": glob, "case_insensitive": True}}}


def _literal_length(pattern: str) -> int:
    return len(pattern.replace("*", "").replace("?", ""))


def _lower(text: str) -> str:
    """Lower case one character at a time, as the engine's tokenizer does: the result does
    not depend on what follows the text (`str.lower` writes a final sigma)."""
    return "".join(char.lower() for char in text)


def _separates(char: str) -> bool:
    """Does this character, which is not a letter or a digit here, end a token in the
    engine for certain? Space, punctuation, symbols and control characters do. A mark
    (an accent or a vowel sign written as its own character) may count as part of the
    word there, so a run beside one is treated as a part of a token."""
    return char.isascii() or unicodedata.category(char)[0] in "ZPSC"


def _glob_tokens(pattern: str) -> Tuple[List[str], List[str]]:
    """What the tokens of a value must look like for a glob over the whole value to match
    it: `(tokens, wildcards)`, lower case.

    Each run of letters and digits in the glob lies inside one token of the value. Where
    the run ends at the edge of the glob or at a character that is not a letter or a
    digit, the token ends there too; where it ends at `*` or `?`, the token may go on
    (`?` may also stand for a character that separates tokens, so it only says "may go
    on"). So a run gives the token itself (`tokens`) or one of `run*`, `*run`, `*run*`
    (`wildcards`): `*AccessKey*` gives `*accesskey*`, `*svc-backup*` gives `*svc` and
    `backup*`, `cre?te-Key*` gives `cre*`, and `key*`.

    Left out: a run of fewer than `MIN_WILDCARD_RUN` characters that is not a whole token
    (it would bring nearly every event), and a run too long to be a token."""
    tokens: List[str] = []
    wildcards: List[str] = []
    pieces = re.split(r"([*?]+)", pattern)
    for index in range(0, len(pieces), 2):
        segment = pieces[index]
        after_wild = index > 0
        before_wild = index + 1 < len(pieces)
        for match in _TOKEN.finditer(segment):
            run = _lower(match.group())
            if _too_long(run):
                continue
            first, last = match.start(), match.end()
            open_left = after_wild if first == 0 else not _separates(segment[first - 1])
            open_right = before_wild if last == len(segment) else not _separates(segment[last])
            if not open_left and not open_right:
                if run not in tokens:
                    tokens.append(run)
                continue
            if len(run) < MIN_WILDCARD_RUN:
                continue
            glob = ("*" if open_left else "") + run + ("*" if open_right else "")
            if glob not in wildcards:
                wildcards.append(glob)
    return tokens, wildcards


def _glob_run(pattern: str) -> List[str]:
    """The longest run of whole tokens that any value matching the glob must contain."""
    best: List[str] = []
    pieces = re.split(r"([*?]+)", pattern)
    for index in range(0, len(pieces), 2):
        segment = pieces[index]
        after_wild = index > 0
        before_wild = index + 1 < len(pieces)
        run: List[str] = []
        for match in _TOKEN.finditer(segment):
            token = match.group().lower()
            partial = (after_wild and match.start() == 0) or \
                      (before_wild and match.end() == len(segment))
            if partial or _too_long(token):
                run = []
                continue
            run.append(token)
            if len(run) > len(best):
                best = list(run)
    return best


def compile_engine_filter(node: Any, caps: Any = None, kinds: Any = None,
                          values: Any = None, cheap: bool = False) -> EngineFilter:
    """Compile a resolved filter AST. Raises QueryError for an unresolved `InSet`, a term
    with no searchable token, or a node that is not a filter node.

    `caps` is the `trailgrep.engine.IndexCaps` of the indexes to search (the weakest when
    there are several); None means the `full` profile. On `lean` and `compact` the terms
    that need the tokens of one field are narrowed through `_all` and are not exact; on
    `compact` a phrase on `_all` becomes its tokens in any order and is not exact.

    `kinds` is what `Engine.field_types` returned for the fields of the filter over the
    indexes and time range to search: `{field: kinds}`, where a field that is absent has
    no value there. None means the engine cannot say, and every kind is possible.

    `values(field, narrowing)` returns every distinct string of `field` among the events
    that match the engine query `narrowing` (None for all of them), or None when it cannot
    list them. With it, a term that is not exact on a field of text is replaced by the
    values that satisfy it. The caller must make sure no event in range holds a string of
    255 bytes or more in the field, since no list can show it.

    `cheap` leaves out the piece of a glob that the engine can only find by walking every
    term (`*0007` in `host=*0007.example.com`) when the glob has a cheaper piece, and
    names what it left out in `EngineFilter.dropped`. The result is still a superset of
    the matches, but it can be a far larger one (every host of the domain), so it is for
    a caller that counts the candidates first, as `execute` does. Without `cheap` the
    narrow form is compiled, which never leaves such a piece out."""
    compiler = _Compiler(caps, kinds, values, cheap)
    part = compiler.compile(node)
    if not part.exact and not compiler.notes:
        compiler.note("part of the filter is checked after the engine")
    query = part.query if part.query is not None else _match_all()
    return EngineFilter(query, part.exact, compiler.notes, tuple(compiler.long_fields),
                        tuple(compiler.dropped))
