"""Turning an entity value into query text that can only ever be one literal.

    quote('a"b')                       # '"a\\"b"'
    match_filter("user", "alice")      # (ecs.user.name="alice" or ecs.user.id="alice" ...)

An entity value arrives from a URL, an alert or a pasted string, so it is hostile until
proven otherwise. Every value goes into a query through `quote`, never by plain string
formatting. Inside double quotes the language gives a meaning to exactly two characters,
the backslash and the double quote (docs/spec/query-language.md, section 1), so escaping
those two keeps any value inside its literal. Control characters are written as escapes
too, which keeps the query on one line in logs and audit events.
"""

from typing import Callable, List, Optional, Sequence

from trailgrep.store.errors import StoreError, ValidationError

from .fields import COPIES, FIELD_MAP, KINDS, MAX_VALUE_LENGTH, FieldRef

__all__ = ["quote", "check_kind", "check_value", "variants", "fold", "term",
           "match_filter", "exists_filter", "search_filter", "usable_fields", "HiddenError",
           "condition", "list_query", "spellings_filter", "LIST_COLUMNS"]


class HiddenError(StoreError):
    """The caller's role masks every field the request would have to read."""

    code = "forbidden"
    status = 403


_SHORT = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
#: Kinds whose values are case-insensitive by nature, so the lower-case form is tried too.
_FOLDED = frozenset(("ip", "domain", "hash"))


def quote(value: str) -> str:
    """`value` as a double-quoted literal of the query language.

    The parser reads the result back as exactly the characters of `value`.
    """
    if not isinstance(value, str):
        raise ValidationError("a value in a query must be text", field="value")
    out = []  # type: List[str]
    for char in value:
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char in _SHORT:
            out.append(_SHORT[char])
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append("\\u%04x" % ord(char))
        else:
            out.append(char)
    return '"%s"' % "".join(out)


def check_kind(kind: object) -> str:
    if not isinstance(kind, str) or kind not in FIELD_MAP:
        raise ValidationError("kind must be one of: %s" % ", ".join(KINDS), field="kind")
    return kind


def check_value(value: object) -> str:
    """The value, or a `ValidationError` saying why it cannot be an entity value."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("an entity value must be non-empty text", field="value")
    if value != value.strip():
        raise ValidationError("an entity value has no surrounding space", field="value")
    if len(value) > MAX_VALUE_LENGTH:
        raise ValidationError("an entity value may be at most %d characters"
                              % MAX_VALUE_LENGTH, field="value")
    return value


def variants(kind: str, value: str) -> List[str]:
    """The spellings to match: the value, and its lower-case form for kinds where case
    carries no meaning (addresses, domains, hashes)."""
    found = [value]
    if kind in _FOLDED and value.lower() != value:
        found.append(value.lower())
    return found


def fold(kind: str, value: str) -> str:
    """The value in the one spelling used to compare it: lower case for kinds where case
    carries no meaning, unchanged otherwise."""
    return value.lower() if kind in _FOLDED else value


def _equals(field: str, values: Sequence[str]) -> str:
    if len(values) == 1:
        return "%s=%s" % (field, quote(values[0]))
    return "%s=(%s)" % (field, " ".join(quote(item) for item in values))


def condition(ref: FieldRef) -> Optional[str]:
    """The filter text for the events in which a field of the table counts, or None for
    a field that always counts."""
    if ref.when_field is None:
        return None
    parts = []  # type: List[str]
    if ref.when_values:
        parts.append(_equals(ref.when_field, ref.when_values))
    if ref.unless_values:
        parts.append("NOT %s" % _equals(ref.when_field, ref.unless_values))
    return " ".join(parts) or None


def term(ref: FieldRef, values: Sequence[str]) -> str:
    """The filter text for one field of the table holding one of `values` exactly."""
    text = _equals(ref.field, values)
    when = condition(ref)
    return text if when is None else "(%s %s)" % (text, when)


#: The columns of `list_query` after the value (and the source type, when asked for).
LIST_COLUMNS = ("events", "first_seen", "last_seen")


#: Words the filter language reads as operators. As a search word they are quoted.
_OPERATORS = ("and", "or", "not")


def list_query(ref: FieldRef, tokens: Sequence[str] = (),
               values: Optional[Sequence[str]] = None, by_source: bool = True) -> str:
    """One aggregation over one field of the table: its values with how many events hold
    each and when the first and the last of them happened, per source type.

    The engine answers it from its index; no event is read. Rows are `value, [_type,]
    events, first_seen, last_seen`.

    tokens: narrow to events that hold these words, the last one as the beginning of a
    word. They are written as bare words, which the engine looks up in the words of the
    whole event: every index profile keeps those, where only some keep the words of each
    field. The rows are therefore the values of the field in events that hold the words
    *somewhere*, and the caller keeps the values that hold them (`manager._matches`). A
    value that holds the words has them in every event it is in, so its count is exact.
    Tokens must come from `trailgrep.core.tokenize.tokenize`: letters and digits only, which
    is what makes it safe to write them unquoted.
    values: narrow to exactly these values of the field.
    """
    parts = []  # type: List[str]
    for token in tokens:
        if not isinstance(token, str) or not token.isalnum():
            raise ValidationError("a search token must be letters and digits", field="q")
    for number, token in enumerate(tokens):
        if number == len(tokens) - 1:
            parts.append(token + "*")
        else:
            parts.append(quote(token) if token.lower() in _OPERATORS else token)
    when = condition(ref)
    if when is not None:
        parts.append(when)
    if values:
        parts.append(_equals(ref.field, values))
    return ("%s | stats count() as events, min(_time) as first_seen, max(_time) as "
            "last_seen by %s%s" % (" ".join(parts) or "*", ref.field,
                                   ", _type" if by_source else ""))


def spellings_filter(kind: str, values: Sequence[str],
                     hidden: Optional[Callable[[str], bool]] = None) -> str:
    """A filter that is true for events that hold any of these spellings of one entity
    in any of its fields. Each event is matched once however many fields hold it."""
    values = [check_value(value) for value in values]
    return "(%s)" % " or ".join(term(ref, values) for ref in usable_fields(kind, hidden))


def usable_fields(kind: str, hidden: Optional[Callable[[str], bool]] = None) -> List[FieldRef]:
    """The fields of a kind that the caller may name in a query.

    hidden: says whether a field is masked for the caller. A query that names a masked
    field is refused whole, so such fields are left out before the query is written.
    Raises `HiddenError` when nothing is left.
    """
    def masked(ref: FieldRef) -> bool:
        if hidden(ref.field) or (ref.when_field is not None and hidden(ref.when_field)):
            return True
        # a copy of a masked field is not read either (`fields.COPIES`)
        return any(hidden(origin) for origin in COPIES.get(ref.field, ()))

    refs = [ref for ref in FIELD_MAP[check_kind(kind)] if hidden is None or not masked(ref)]
    if not refs:
        raise HiddenError("Your role masks every field that holds a %s, so there is "
                          "nothing to show. Ask an administrator to change the role's "
                          "masked fields." % kind.replace("_", " "), kind=kind)
    return refs


def match_filter(kind: str, value: str,
                 hidden: Optional[Callable[[str], bool]] = None) -> str:
    """A filter that is true for events that mention this entity in any of its fields."""
    values = variants(check_kind(kind), check_value(value))
    return "(%s)" % " or ".join(term(ref, values) for ref in usable_fields(kind, hidden))


def _any_field(kinds: Sequence[str], hidden: Optional[Callable[[str], bool]],
               operand: str) -> str:
    parts = []  # type: List[str]
    for kind in kinds:
        try:
            refs = usable_fields(kind, hidden)
        except HiddenError:
            continue
        for ref in refs:
            text = "%s:%s" % (ref.field, operand)
            when = condition(ref)
            if when is not None:
                text = "(%s %s)" % (text, when)
            if text not in parts:
                parts.append(text)
    if not parts:
        raise HiddenError("Your role masks every field that holds an entity, so there "
                          "is nothing to search. Ask an administrator to change the "
                          "role's masked fields.")
    return "(%s)" % " or ".join(parts)


def exists_filter(kinds: Sequence[str],
                  hidden: Optional[Callable[[str], bool]] = None) -> str:
    """A filter that is true for events that hold any entity of the given kinds."""
    return _any_field(kinds, hidden, "*")


def search_filter(kinds: Sequence[str], tokens: Sequence[str],
                  hidden: Optional[Callable[[str], bool]] = None) -> str:
    """A filter for events whose entity fields hold these tokens in order, the last one
    as a prefix. `tokens` must come from `trailgrep.core.tokenize.tokenize`: such tokens
    are letters and digits only, which is what makes it safe to write them unquoted.
    """
    if not tokens:
        return exists_filter(kinds, hidden)
    for token in tokens:
        if not isinstance(token, str) or not token.isalnum():
            raise ValidationError("a search token must be letters and digits", field="q")
    return _any_field(kinds, hidden, ".".join(tokens) + "*")
