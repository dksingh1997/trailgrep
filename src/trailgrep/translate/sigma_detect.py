"""The `detection` section of a Sigma rule turned into a condition.

Follows the Sigma specification 2.1: search identifiers that are maps (fields joined by
`and`), lists of maps (`or`), lists of keywords (`or`), value lists (`or`, or `and` with
`|all`), value modifiers applied in the order written, and the condition grammar
(`and`, `or`, `not`, brackets, `1 of`, `all of`, `them`, `*` in identifier patterns).

Anything that cannot be expressed exactly raises `Unsupported` with the reason; the caller
turns that into a refusal of the whole rule.
"""

from __future__ import annotations

import base64
import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from . import build
from .build import MANY, ONE, Cond, OneOf, Part
from .pipelines import Pipeline
from .result import Unsupported

__all__ = ["sigma_parts", "Detection", "Aggregation", "MODIFIERS"]

#: Every modifier this converter reads. `expand` and the time modifiers are known but
#: refused with their own message.
MODIFIERS = frozenset([
    "contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "base64",
    "base64offset", "utf16le", "utf16be", "utf16", "wide", "windash", "exists", "gt", "gte",
    "lt", "lte", "cased", "fieldref", "neq",
])
_TIME_MODIFIERS = frozenset(["minute", "hour", "day", "week", "month", "year"])
_SHAPES = ("contains", "startswith", "endswith")
_COMPARE = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
_ENCODINGS = {"utf16le": "utf-16-le", "wide": "utf-16-le", "utf16be": "utf-16-be",
              "utf16": "utf-16"}
#: `windash`: the characters a Windows command line flag may start with.
DASHES = "-/\u2013\u2014\u2015"
_WINDASH = re.compile(r"\B[-/]\b")


def sigma_parts(text: str) -> List[Part]:
    """Split a Sigma string into literals and wildcards. A backslash escapes `*`, `?`
    and itself; before any other character it is a plain backslash."""
    parts: List[Part] = []
    buffer: List[str] = []
    i = 0
    size = len(text)
    while i < size:
        char = text[i]
        if char == "\\" and i + 1 < size and text[i + 1] in "*?\\":
            buffer.append(text[i + 1])
            i += 2
            continue
        if char in "*?":
            if buffer:
                parts.append("".join(buffer))
                buffer = []
            parts.append(MANY if char == "*" else ONE)
        else:
            buffer.append(char)
        i += 1
    if buffer:
        parts.append("".join(buffer))
    return parts


def _literal(parts: Sequence[Part], modifier: str) -> str:
    if any(not isinstance(part, str) for part in parts):
        raise Unsupported("the `%s` modifier cannot be applied to a value with wildcards"
                          % modifier)
    return "".join(parts)  # type: ignore[arg-type]


def _base64_offsets(data: bytes) -> List[str]:
    """The three forms `data` can take inside a longer base64 text, with the characters
    that depend on the neighbouring bytes cut off."""
    starts = (0, 2, 3)
    ends = (None, -3, -2)
    out = []
    for shift in range(3):
        encoded = base64.b64encode(b" " * shift + data).decode("ascii")
        out.append(encoded[starts[shift]:ends[(len(data) + shift) % 3]])
    return out


def _windash(parts: Sequence[Part]) -> List[Part]:
    out: List[Part] = []
    for part in parts:
        if not isinstance(part, str):
            out.append(part)
            continue
        last = 0
        for match in _WINDASH.finditer(part):
            if match.start() > last:
                out.append(part[last:match.start()])
            out.append(OneOf(DASHES))
            last = match.end()
        if last < len(part):
            out.append(part[last:])
    return out


class Aggregation(object):
    """The deprecated `| count(field) by group > n` tail of a condition."""

    def __init__(self, func: str, field: Optional[str], group: Optional[str], op: str,
                 number: Union[int, float]):
        self.func = func
        self.field = field
        self.group = group
        self.op = op
        self.number = number


_AGGREGATION = re.compile(
    r"\s*(count|min|max|avg|sum)\s*\(\s*([^)\s]*)\s*\)\s*(?:by\s+(\S+)\s*)?"
    r"(>=|<=|==|=|>|<)\s*(-?[0-9]+(?:\.[0-9]+)?)\s*\Z", re.IGNORECASE)
_CONDITION_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


class Detection(object):
    """One rule's `detection` mapping, converted on demand.

    `condition()` returns the condition for the rule's `condition` attribute (a list of
    conditions is joined by `or`) and the legacy aggregation, if any.
    """

    def __init__(self, detection: Any, pipeline: Pipeline, case_sensitive: bool = False):
        if not isinstance(detection, dict):
            raise Unsupported("`detection` must be a mapping of search identifiers")
        self.pipeline = pipeline
        self.case_sensitive = case_sensitive
        self.raw_condition = detection.get("condition")
        self.timeframe = detection.get("timeframe")
        self.selections: Dict[str, Any] = {
            str(name): body for name, body in detection.items()
            if name not in ("condition", "timeframe")}
        self._built: Dict[str, Cond] = {}
        self.fields: List[str] = []

    # -- fields and values ---------------------------------------------------------

    def _field(self, name: str) -> str:
        field = self.pipeline.field(name)
        if field not in self.fields:
            self.fields.append(field)
        return field

    def _patterns(self, field: Optional[str], value: Any,
                  transforms: Sequence[str]) -> List[List[Part]]:
        """One value after its transformation modifiers: the alternative patterns."""
        text = build.leaf_to_str(value) if not isinstance(value, str) else value
        if field is not None:
            text = self.pipeline.value(field, text)
        work: List[Any] = [sigma_parts(text)]
        pending_bytes = False
        for name in transforms:
            if name in _ENCODINGS:
                encoded = []
                for item in work:
                    plain = _literal(item, name)
                    data = plain.encode(_ENCODINGS[name])
                    if name == "utf16":
                        data = b"\xff\xfe" + plain.encode("utf-16-le")
                    encoded.append(data)
                work = encoded
                pending_bytes = True
            elif name in ("base64", "base64offset"):
                encoded = []
                for item in work:
                    data = item if isinstance(item, bytes) else _literal(item, name).encode("utf-8")
                    if name == "base64":
                        encoded.append([base64.b64encode(data).decode("ascii")])
                    else:
                        encoded.extend([form] for form in _base64_offsets(data))
                work = encoded
                pending_bytes = False
            elif pending_bytes:
                raise Unsupported(
                    "the `%s` modifier follows a UTF-16 encoding without `base64` or "
                    "`base64offset` in between" % name)
            elif name == "windash":
                work = [_windash(item) for item in work]
            elif name == "contains":
                work = [[MANY] + list(item) + [MANY] for item in work]
            elif name == "startswith":
                work = [list(item) + [MANY] for item in work]
            elif name == "endswith":
                work = [[MANY] + list(item) for item in work]
        if pending_bytes:
            raise Unsupported("a UTF-16 modifier must be followed by `base64` or `base64offset`")
        return work

    def _field_cond(self, key: str, value: Any) -> Cond:
        pieces = str(key).split("|")
        name, modifiers = pieces[0].strip(), [m.strip() for m in pieces[1:]]
        for modifier in modifiers:
            if modifier == "expand":
                raise Unsupported(
                    "the `expand` modifier on `%s` needs placeholder values (such as "
                    "%%Administrators%%) that Trailgrep does not have" % (name or "keywords"),
                    "Replace the placeholder with the real values and import again.")
            if modifier in _TIME_MODIFIERS:
                raise Unsupported("the time modifier `%s` on `%s` is not supported"
                                  % (modifier, name))
            if modifier not in MODIFIERS:
                raise Unsupported("the modifier `%s` on `%s` is not known" % (modifier, name))
        for flag in ("i", "m", "s"):
            if flag in modifiers and "re" not in modifiers:
                raise Unsupported("the `%s` modifier is only valid after `re`" % flag)
        values = list(value) if isinstance(value, (list, tuple)) else [value]
        if not values:
            raise Unsupported("`%s` has an empty list of values" % key)
        require_all = "all" in modifiers
        cased = "cased" in modifiers or self.case_sensitive
        transforms = [m for m in modifiers
                      if m in _SHAPES or m in _ENCODINGS
                      or m in ("base64", "base64offset", "windash")]
        if not name:
            cond = self._keywords(values, modifiers, transforms, require_all)
        else:
            cond = self._typed(self._field(name), name, values, modifiers, transforms,
                               require_all, cased)
        return build.negate(cond) if "neq" in modifiers else cond

    def _keywords(self, values: Sequence[Any], modifiers: Sequence[str],
                  transforms: Sequence[str], require_all: bool) -> Cond:
        for modifier in modifiers:
            if modifier not in ("all", "contains", "windash", "neq"):
                raise Unsupported("the modifier `%s` cannot be used on keywords" % modifier)
        conds = []
        for value in values:
            if value is None or isinstance(value, (dict, list)):
                raise Unsupported("a keyword must be text or a number")
            kept = [m for m in transforms if m == "windash"]
            for parts in self._patterns(None, value, kept):
                conds.append(build.keyword(parts))
        return build.all_of(conds) if require_all else build.any_of(conds)

    def _typed(self, field: str, name: str, values: Sequence[Any], modifiers: Sequence[str],
               transforms: Sequence[str], require_all: bool, cased: bool) -> Cond:
        join: Callable[[Sequence[Cond]], Cond] = build.all_of if require_all else build.any_of
        if "exists" in modifiers:
            if len(values) != 1 or str(values[0]).lower() not in ("true", "false"):
                raise Unsupported("`%s|exists` takes true or false" % name)
            return build.exists(field, str(values[0]).lower() == "true")
        if "re" in modifiers:
            flags = "".join(flag for flag in "ims" if flag in modifiers)
            return join([build.regex_match(field, str(v), flags) for v in values])
        if "cidr" in modifiers:
            return join([build.cidr_match(field, str(v)) for v in values])
        compare = [m for m in modifiers if m in _COMPARE]
        if compare:
            conds = []
            for v in values:
                number = _number(v)
                if number is None:
                    raise Unsupported("`%s|%s` needs a number, not %r" % (name, compare[0], v))
                conds.append(build.number_compare(field, _COMPARE[compare[0]], number))
            return join(conds)
        if "fieldref" in modifiers:
            shapes = [m for m in modifiers if m in _SHAPES]
            conds = [build.field_compare(field, self._field(str(v)),
                                         shapes[0] if shapes else "equals", cased)
                     for v in values]
            return join(conds)
        # Plain values: null, booleans, numbers and strings, possibly transformed.
        conds = []
        alternatives: List[List[List[Part]]] = []
        for v in values:
            if isinstance(v, (dict, list)):
                raise Unsupported("the value of `%s` must be text, a number, a boolean or null"
                                  % name)
            if v is None:
                conds.append(build.exists(field, False))
            elif isinstance(v, bool) and not transforms:
                conds.append(build.equals_bool(field, v))
            elif isinstance(v, (int, float)) and not isinstance(v, bool) and not transforms:
                conds.append(build.equals_number(field, v))
            else:
                alternatives.append(self._patterns(field, v, transforms))
        if require_all:
            conds.extend(build.match_values(field, forms, cased) for forms in alternatives)
            return build.all_of(conds)
        merged = [parts for forms in alternatives for parts in forms]
        if merged:
            conds.append(build.match_values(field, merged, cased))
        return build.any_of(conds)

    # -- search identifiers ----------------------------------------------------------

    def _map(self, body: Dict[Any, Any]) -> Cond:
        if not body:
            raise Unsupported("a search identifier is an empty map")
        return build.all_of([self._field_cond(key, value) for key, value in body.items()])

    def selection(self, name: str) -> Cond:
        if name in self._built:
            return self._built[name]
        body = self.selections[name]
        if isinstance(body, dict):
            cond = self._map(body)
        elif isinstance(body, list):
            if not body:
                raise Unsupported("the search identifier `%s` is an empty list" % name)
            conds = []
            words = []
            for item in body:
                if isinstance(item, dict):
                    conds.append(self._map(item))
                elif item is None or isinstance(item, list):
                    raise Unsupported("the search identifier `%s` has an item that is neither "
                                      "a map nor a keyword" % name)
                else:
                    words.append(item)
            if words:
                conds.append(self._keywords(words, (), (), False))
            cond = build.any_of(conds)
        else:
            raise Unsupported("the search identifier `%s` must be a map or a list" % name)
        self._built[name] = cond
        return cond

    def _targets(self, pattern: str) -> List[str]:
        if pattern.lower() == "them":
            names = [name for name in self.selections if not name.startswith("_")]
        else:
            regex = re.compile(".*".join(re.escape(piece) for piece in pattern.split("*")) + r"\Z")
            names = [name for name in self.selections if regex.match(name)]
        if not names:
            raise Unsupported("the condition refers to `%s`, which names no search identifier"
                              % pattern)
        return names

    # -- condition -------------------------------------------------------------------

    def condition(self) -> Tuple[Cond, Optional[Aggregation]]:
        raw = self.raw_condition
        if raw is None:
            raise Unsupported("the rule has no `condition`")
        texts = [str(item) for item in raw] if isinstance(raw, list) else [str(raw)]
        if not texts:
            raise Unsupported("the rule has an empty `condition`")
        conds = []
        aggregation: Optional[Aggregation] = None
        for text in texts:
            head, bar, tail = text.partition("|")
            if bar:
                if len(texts) > 1:
                    raise Unsupported("an aggregation in a list of conditions is not supported")
                aggregation = self._aggregation(tail)
            conds.append(_ConditionParser(head, self).parse())
        return build.any_of(conds), aggregation

    def _aggregation(self, text: str) -> Aggregation:
        if re.match(r"\s*near\b", text, re.IGNORECASE):
            raise Unsupported(
                "the `near` aggregation is not supported",
                "Write the relationship as a Sigma correlation rule (type `temporal`).")
        match = _AGGREGATION.match(text)
        if not match:
            raise Unsupported("the aggregation `%s` in the condition cannot be read"
                              % text.strip())
        func, field, group, op, number = match.groups()
        func = func.lower()
        if func != "count" and not field:
            raise Unsupported("the aggregation `%s()` needs a field" % func)
        value: Union[int, float] = float(number) if "." in number else int(number)
        return Aggregation(func, self._field(field) if field else None,
                           self._field(group) if group else None,
                           "==" if op == "=" else op, value)


def _number(value: Any) -> Union[int, float, None]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return build.parse_number(value.strip())
    return None


class _ConditionParser(object):
    """Recursive descent over a condition. Precedence, loosest first: or, and, not,
    `x of`, brackets."""

    def __init__(self, text: str, detection: Detection):
        self.text = text
        self.detection = detection
        self.tokens = [m.group(1) for m in _CONDITION_TOKEN.finditer(text)]
        self.pos = 0
        self.depth = 0

    def _peek(self) -> Optional[str]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> Optional[str]:
        token = self._peek()
        self.pos += 1
        return token

    def _is(self, word: str) -> bool:
        token = self._peek()
        return token is not None and token.lower() == word

    def parse(self) -> Cond:
        if not self.tokens:
            raise Unsupported("the rule has an empty `condition`")
        cond = self._or()
        if self._peek() is not None:
            raise Unsupported("the condition `%s` cannot be read at `%s`"
                              % (self.text.strip(), self._peek()))
        return cond

    def _or(self) -> Cond:
        conds = [self._and()]
        while self._is("or"):
            self.pos += 1
            conds.append(self._and())
        return build.any_of(conds)

    def _and(self) -> Cond:
        conds = [self._not()]
        while self._is("and"):
            self.pos += 1
            conds.append(self._not())
        return build.all_of(conds)

    def _not(self) -> Cond:
        if self._is("not"):
            self.pos += 1
            self.depth += 1
            if self.depth > 50:
                raise Unsupported("the condition is nested too deeply")
            cond = build.negate(self._not())
            self.depth -= 1
            return cond
        return self._atom()

    def _atom(self) -> Cond:
        token = self._next()
        if token is None:
            raise Unsupported("the condition `%s` ends too early" % self.text.strip())
        if token == "(":
            self.depth += 1
            if self.depth > 50:
                raise Unsupported("the condition is nested too deeply")
            cond = self._or()
            if self._next() != ")":
                raise Unsupported("the condition `%s` has an unclosed bracket"
                                  % self.text.strip())
            self.depth -= 1
            return cond
        if token == ")" or token.lower() in ("and", "or", "of"):
            raise Unsupported("the condition `%s` cannot be read at `%s`"
                              % (self.text.strip(), token))
        if self._is("of"):
            self.pos += 1
            target = self._next()
            if target is None or target in ("(", ")"):
                raise Unsupported("`%s of` needs a search identifier pattern or `them`" % token)
            names = self.detection._targets(target)
            conds = [self.detection.selection(name) for name in names]
            if token.lower() == "all":
                return build.all_of(conds)
            if token == "1":
                return build.any_of(conds)
            raise Unsupported(
                "`%s of %s`: only `1 of` and `all of` are in the Sigma specification"
                % (token, target))
        if token not in self.detection.selections:
            raise Unsupported("the condition refers to `%s`, which is not a search identifier"
                              % token)
        return self.detection.selection(token)
