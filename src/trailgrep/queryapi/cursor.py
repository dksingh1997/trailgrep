"""What the user is typing: the autocomplete context at a cursor position.

    context = cursor_context("_type=okta eventType:us", 23)
    context.kind, context.field, context.prefix, (context.start, context.end)
    # ("value", "eventType", "us", (21, 23))

This is not the parser. It reads the text before the cursor loosely, never raises, and
works on text the parser would refuse (an open quote, a dangling pipe, half a stage).
Only the bounds of the word under the cursor look at the text after it.

Kinds:

| kind | the cursor is | extra |
|---|---|---|
| `field` | at a new filter term | `after`: the bare word before it, if any |
| `operator` | after a field name, where `:`, `=`, `>=` ... fit | `field` |
| `value` | after `field:` or `field=`, in a group or in its quotes | `field`, `op`, `quoted` |
| `stage` | right after a pipe | |
| `aggregate` | in `stats` or `timechart`, where an aggregate fits | `stage`, `args` |
| `function` | in `where` or `eval`, where a function or column fits | `stage` |
| `by` | after `by` | `stage` |
| `column` | where a field or column name fits (`sort`, `top`, inside `sum(`) | `stage` |
| `keyword` | after an aggregate, where `by` or `as` fits | `stage` |
| `none` | inside a string, a number, a name being invented | |

`start` and `end` bound the text a chosen suggestion replaces; for a value, `term_start`
is where its whole term (`field`, operator and value) begins. `segment_start` is where
the current filter or stage begins, `statement_start` where the query it belongs to begins
(after `let ...;` or `{{`), and `pipes` the offsets of the pipes between the two.
"""

import re
from typing import Any, Callable, List, Optional, Tuple

from ..query.lexer import BARE_PREFIXES, FIELD_ALIASES
from .vocabulary import is_aggregate_stage, stage_args

__all__ = ["Cursor", "cursor_context"]

_OPS = ("!=", ">=", "<=", ":", "=", ">", "<")
_FIELD = r"[@%]?[A-Za-z_*][A-Za-z0-9_\-*]*(?:\.[A-Za-z0-9_*@%][A-Za-z0-9_\-*]*)*"
_TERM = re.compile(r"(?P<field>%s)(?P<op>!=|>=|<=|:|=|>|<)(?P<value>.*)\Z" % _FIELD, re.S)
_FIELD_ONLY = re.compile(r"(?:%s)\Z" % _FIELD)
_LEAD_OP = re.compile(r"(?P<op>!=|>=|<=|=|>|<)(?P<value>.+)\Z", re.S)
_FILTER_BREAK = " \t\r\n()|\"'`"
_STAGE_NAME = re.compile(r"\s*([A-Za-z_][A-Za-z0-9_]*)?")
_STAGE_TOKEN = re.compile(
    r"(?P<space>\s+)|(?P<number>\d+(?:\.\d+)?[a-z]*)"
    r"|(?P<name>[A-Za-z_@%][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_@%*][A-Za-z0-9_\-*]*)*)"
    r"|(?P<var>\$[A-Za-z0-9_]*)|(?P<op>==|!=|>=|<=|[=<>+\-*/%:])|(?P<other>.)", re.S)
_RAW = re.compile(r'r(#{0,4})"')
_WORD_CHAR = re.compile(r"[A-Za-z0-9_]")
_STAGE_WORD_TAIL = re.compile(r"[A-Za-z0-9_.@%\-*]*")
_EXPR_WORD_TAIL = re.compile(r"[A-Za-z0-9_.@%]*")
_NAME_TAIL = re.compile(r"[A-Za-z0-9_]*")
_LET = re.compile(r"\s*let\s", re.I)


class Cursor(object):
    __slots__ = ("kind", "prefix", "start", "end", "field", "op", "stage", "quoted", "after",
                 "args", "term_start", "segment_start", "statement_start", "pipes", "nested")

    def __init__(self, kind: str, prefix: str = "", start: int = 0, end: int = 0, **extra: Any):
        self.kind = kind
        self.prefix = prefix
        self.start = start
        self.end = end
        self.field = None  # type: Optional[str]
        self.op = None  # type: Optional[str]
        self.stage = None  # type: Optional[str]
        self.quoted = False
        self.after = None  # type: Optional[str]
        self.args = ""
        self.term_start = start
        self.segment_start = 0
        self.statement_start = 0
        self.pipes = []  # type: List[int]
        self.nested = False
        for name, value in extra.items():
            setattr(self, name, value)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "prefix": self.prefix, "field": self.field, "op": self.op,
                "stage": self.stage}

    def __repr__(self) -> str:
        return "Cursor(%s %r %d:%d field=%r stage=%r)" % (
            self.kind, self.prefix, self.start, self.end, self.field, self.stage)


class _Frame(object):
    """One query: the whole text, or the inside of a `{{ subquery }}`."""

    __slots__ = ("statement_start", "segment_start", "in_stage", "pipes")

    def __init__(self, start: int):
        self.statement_start = start
        self.segment_start = start
        self.in_stage = False
        self.pipes = []  # type: List[int]


def _string_end(text: str, start: int, limit: int) -> Tuple[int, bool]:
    """`(end, closed)` for the quoted string that opens at `start`, read up to `limit`."""
    quote = text[start]
    position = start + 1
    while position < limit:
        if text[position] == "\\" and quote != "`":
            position += 2
            continue
        if text[position] == quote:
            return position + 1, True
        position += 1
    return limit, False


def _regex_starts(text: str, position: int, segment_start: int) -> bool:
    """True when the `/` at `position` opens a regex literal: it follows `(`, `,` or an
    operator, where a division cannot be."""
    back = position - 1
    while back >= segment_start and text[back] in " \t\r\n":
        back -= 1
    return back >= segment_start and text[back] in "(,=<>!~"


def _scan(text: str, cursor: int) -> Tuple[_Frame, int, Optional[int]]:
    """Walk the text before the cursor. Returns the innermost frame, how deep it is nested
    and the offset of the quote (or regex) the cursor is inside, if any."""
    frames = [_Frame(0)]
    position = 0
    while position < cursor:
        char = text[position]
        frame = frames[-1]
        if char in "\"'`":
            end, closed = _string_end(text, position, cursor)
            if not closed:
                return frame, len(frames) - 1, position
            position = end
            continue
        if char == "r" and (position == 0 or not _WORD_CHAR.match(text[position - 1])):
            raw = _RAW.match(text, position)
            if raw:
                close = text.find('"' + raw.group(1), raw.end(), cursor)
                if close < 0:
                    return frame, len(frames) - 1, position
                position = close + 1 + len(raw.group(1))
                continue
        if char == "/" and frame.in_stage and _regex_starts(text, position, frame.segment_start):
            end, closed = _string_end(text, position, cursor)
            if not closed:
                return frame, len(frames) - 1, position
            position = end
            continue
        if text.startswith("{{", position):
            frames.append(_Frame(position + 2))
            position += 2
            continue
        if text.startswith("}}", position):
            if len(frames) > 1:
                frames.pop()
            position += 2
            continue
        if char == "|":
            frame.in_stage = True
            frame.segment_start = position + 1
            frame.pipes.append(position)
        elif char == ";":
            frame.in_stage = False
            frame.segment_start = frame.statement_start = position + 1
            frame.pipes = []
        position += 1
    return frames[-1], len(frames) - 1, None


def cursor_context(text: Any, cursor: Any = None,
                   is_field: Optional[Callable[[str], bool]] = None) -> Cursor:
    """The context at `cursor` (default: the end of the text). `is_field(name)` says
    whether a bare word is a known field, which is what makes `status ` ask for an
    operator instead of a new term."""
    source = text if isinstance(text, str) else ""
    if isinstance(cursor, bool) or not isinstance(cursor, int):
        cursor = len(source)
    cursor = max(0, min(len(source), cursor))
    frame, depth, quote = _scan(source, cursor)
    if frame.in_stage:
        found = _stage_context(source, cursor, frame.segment_start, quote)
    elif _LET.match(source, frame.segment_start, cursor):
        found = Cursor("none", "", cursor, cursor)  # a `let` statement, not a filter
    else:
        found = _filter_context(source, cursor, frame.segment_start, quote, is_field)
    found.segment_start = frame.segment_start
    found.statement_start = frame.statement_start
    found.pipes = list(frame.pipes)
    found.nested = depth > 0
    return found


# --------------------------------------------------------------------------- filter text


def _filter_tokens(text: str, start: int, end: int) -> List[Tuple[str, int, int]]:
    """`(kind, start, end)` with kinds `word`, `string`, `(` and `)`."""
    tokens = []  # type: List[Tuple[str, int, int]]
    position = start
    while position < end:
        char = text[position]
        if char in " \t\r\n":
            position += 1
        elif char in "()":
            tokens.append((char, position, position + 1))
            position += 1
        elif char in "\"'`":
            close, _ = _string_end(text, position, end)
            tokens.append(("string", position, close))
            position = close
        else:
            stop = position
            while stop < end and text[stop] not in _FILTER_BREAK:
                stop += 1
            stop = max(stop, position + 1)
            tokens.append(("word", position, stop))
            position = stop
    return tokens


def _word_end(text: str, cursor: int, extra: str = "") -> int:
    stop = cursor
    while stop < len(text) and text[stop] not in _FILTER_BREAK and text[stop] not in extra:
        stop += 1
    return stop


def _field_name(name: str) -> str:
    return FIELD_ALIASES.get(name, name)


def _value(owner: Tuple[str, str, int], prefix: str, start: int, end: int,
           quoted: bool = False) -> Cursor:
    return Cursor("value", prefix, start, end, field=_field_name(owner[0]), op=owner[1],
                  quoted=quoted, term_start=owner[2])


def _op_before(text: str, tokens: List[Tuple[str, int, int]]) -> Optional[Tuple[str, str, int]]:
    """`(field, op, start)` when the last tokens are `field op` or `field<op>` with no value
    yet; `start` is where the field begins."""
    if not tokens or tokens[-1][0] != "word":
        return None
    word = text[tokens[-1][1]:tokens[-1][2]]
    if word in _OPS and word != ":":
        if len(tokens) >= 2 and tokens[-2][0] == "word":
            field = text[tokens[-2][1]:tokens[-2][2]]
            if _FIELD_ONLY.match(field):
                return field, word, tokens[-2][1]
        return None
    term = _TERM.match(word)
    if term and not term.group("value") and not word.lower().startswith(BARE_PREFIXES):
        return term.group("field"), term.group("op"), tokens[-1][1]
    return None


def _filter_context(text: str, cursor: int, segment_start: int, quote: Optional[int],
                    is_field: Optional[Callable[[str], bool]]) -> Cursor:
    limit = cursor if quote is None else quote
    tokens = _filter_tokens(text, segment_start, limit)
    groups = []  # type: List[Optional[Tuple[str, str, int]]]
    for number, (kind, start, _) in enumerate(tokens):
        if kind == "(":
            owner = _op_before(text, tokens[:number]) if number else None
            touching = bool(number) and tokens[number - 1][2] == start
            groups.append(owner if owner and touching and owner[1] in (":", "=") else None)
        elif kind == ")" and groups:
            groups.pop()
    group = groups[-1] if groups else None

    if quote is not None:
        owner = group
        if owner is None and tokens and tokens[-1][0] == "word":
            owner = _op_before(text, tokens)
        if owner is None or text[quote] not in "\"'":
            return Cursor("none", "", cursor, cursor)  # a quoted phrase, or a raw string
        end, closed = _string_end(text, quote, len(text))
        prefix = text[quote + 1:cursor].replace("\\\\", "\\").replace('\\"', '"')
        return _value(owner, prefix, quote, end if closed else cursor, quoted=True)

    word_start = cursor
    if tokens and tokens[-1][0] == "word" and tokens[-1][2] == cursor:
        word_start = tokens[-1][1]
        tokens = tokens[:-1]
    word = text[word_start:cursor]

    if group is not None:
        cut = word.rfind(",") + 1
        return _value(group, word[cut:], word_start + cut, _word_end(text, cursor, ","))
    if word.startswith("$"):
        return Cursor("none", "", cursor, cursor)

    # `field= value`: after the operator the whole word is the value, even `aws:cloudtrail`.
    pending = _op_before(text, tokens)
    if pending is not None:
        return _value(pending, word, word_start, _word_end(text, cursor))
    if word.lower().startswith(BARE_PREFIXES):
        return Cursor("none", "", cursor, cursor)  # arn:..., https://...: always a bare term
    term = _TERM.match(word)
    if term:
        start = word_start + len(term.group("field")) + len(term.group("op"))
        return _value((term.group("field"), term.group("op"), word_start), term.group("value"),
                      start, _word_end(text, cursor))
    previous = tokens[-1] if tokens else None
    previous_word = text[previous[1]:previous[2]] if previous and previous[0] == "word" else None
    if word in _OPS[:3] + _OPS[4:] or word == "!":
        if previous_word and _FIELD_ONLY.match(previous_word):
            return Cursor("operator", word, word_start, _word_end(text, cursor),
                          field=_field_name(previous_word))
        return Cursor("none", "", cursor, cursor)
    if word.endswith("!") and _FIELD_ONLY.match(word[:-1]):
        return Cursor("operator", "!", cursor - 1, cursor, field=_field_name(word[:-1]))
    glued = _LEAD_OP.match(word)
    if glued and previous_word and _FIELD_ONLY.match(previous_word):
        return _value((previous_word, glued.group("op"), previous[1]), glued.group("value"),
                      word_start + len(glued.group("op")), _word_end(text, cursor))
    if not word and previous_word and _FIELD_ONLY.match(previous_word) \
            and previous_word.lower() not in ("and", "or", "not") \
            and is_field is not None and is_field(_field_name(previous_word)):
        return Cursor("operator", "", cursor, cursor, field=_field_name(previous_word))
    if word and word[0] in ":=<>!":
        return Cursor("none", "", cursor, cursor)  # an operator with no field before it
    # A new term. Choosing a field replaces the name only, not an operator after it.
    end = cursor
    while end < len(text) and text[end] not in _FILTER_BREAK and text[end] not in ":=<>!":
        end += 1
    return Cursor("field", word, word_start, end, after=previous_word)


# --------------------------------------------------------------------------- stage text


def _stage_tokens(text: str, start: int, end: int) -> List[Tuple[str, int, int]]:
    tokens = []
    position = start
    while position < end:
        if text[position] in "\"'`":
            close, _ = _string_end(text, position, end)
            tokens.append(("string", position, close))
            position = close
            continue
        found = _STAGE_TOKEN.match(text, position, end)
        if found is None:
            break
        if found.lastgroup != "space":
            kind = found.lastgroup
            tokens.append((found.group() if kind == "other" else kind, found.start(), found.end()))
        position = found.end()
    return tokens


def _stage_context(text: str, cursor: int, segment_start: int, quote: Optional[int]) -> Cursor:
    head = _STAGE_NAME.match(text, segment_start, cursor)
    name = (head.group(1) or "").lower()
    if head.end() == cursor and quote is None:
        return Cursor("stage", head.group(1) or "", cursor - len(name),
                      _NAME_TAIL.match(text, cursor).end())
    none = Cursor("none", "", cursor, cursor, stage=name)
    takes = stage_args(name)
    if quote is not None or takes in (None, "number", "none"):
        return none

    if takes == "expr":  # `where emp.email:x`: a filter term used as a condition
        raw_start = cursor
        while raw_start > head.end() and text[raw_start - 1] not in " \t\r\n(),":
            raw_start -= 1
        term = _TERM.match(text[raw_start:cursor])
        if term and term.group("op") == ":":
            start = raw_start + len(term.group("field")) + 1
            found = _value((term.group("field"), ":", raw_start), term.group("value"), start,
                           _word_end(text, cursor, ","))
            found.stage = name
            return found
    tokens = _stage_tokens(text, head.end(), cursor)
    base = 1 if tokens and tokens[0][0] == "(" and tokens[0][1] == head.end() else 0
    word_start = cursor
    if tokens and tokens[-1][0] == "name" and tokens[-1][2] == cursor:
        word_start = tokens[-1][1]
        tokens = tokens[:-1]
    word = text[word_start:cursor]
    touching = tokens[-1] if tokens and tokens[-1][2] == cursor and not word else None
    depth, saw_by, top_comma, top_assign = 0, False, -1, -1
    for number, (kind, start, stop) in enumerate(tokens):
        if kind == "(":
            depth += 1
        elif kind == ")":
            depth = max(depth - 1, 0)
        elif depth == base:
            if kind == "name" and text[start:stop].lower() == "by":
                saw_by = True
            elif kind == ",":
                top_comma = number
            elif kind == "op" and text[start:stop] == "=":
                top_assign = number
    previous = tokens[-1] if tokens else None
    previous_text = text[previous[1]:previous[2]].lower() if previous else ""
    expression = takes == "expr" or (takes == "aggs" and depth > base)
    tail = _EXPR_WORD_TAIL if expression else _STAGE_WORD_TAIL
    end = tail.match(text, cursor).end()

    def make(kind: str) -> Cursor:
        return Cursor(kind, word, word_start, end, stage=name, args=text[head.end():cursor])

    if touching is not None and touching[0] in ("number", "string", "var"):
        return none
    if touching is not None and touching[0] == "op" and not expression \
            and not (takes == "fields" and text[touching[1]:touching[2]] == "-"):
        return none  # `span=`; but `sort -` still takes a column
    if touching is not None and touching[0] == ")":
        return none
    if previous is not None and previous[0] == "name" and previous_text == "as":
        return none  # naming a column

    if takes == "aggs":
        if saw_by:
            return make("by")
        if depth > base:
            return make("column")
        after_alias = len(tokens) >= 2 and tokens[-2][0] == "name" \
            and text[tokens[-2][1]:tokens[-2][2]].lower() == "as"
        if previous is not None and (previous[0] == ")" or after_alias):
            return make("keyword")
        return make("aggregate")
    if takes == "expr":
        if name == "eval" and top_assign <= top_comma:
            return none  # naming the new column
        return make("function")
    if takes == "fields":
        if is_aggregate_stage(name) or name == "groupbycount":
            return make("by" if saw_by else "column")
        if name == "rex" and any(kind == "name" for kind, _, _ in tokens):
            return none
        return make("column")
    if name == "join" and previous is not None and previous_text == "on":
        return make("column")
    return none
