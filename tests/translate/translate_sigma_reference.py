"""A direct evaluation of a Sigma rule against one event, for the translation tests.

This is written from the Sigma specification and shares no code with
`trailgrep.translate`: values become regular expressions, the condition becomes a Python
boolean expression. The tests run a converted rule and this evaluator over the same
events and require the same answers.

Semantics used (Sigma specification 2.1):

- Values are matched against the whole field value, ignoring case, with `*` and `?` as
  wildcards and `\\` escaping a wildcard or itself.
- A field that holds several values matches when any of them does.
- `null` matches a field with no value; `''` matches an empty string.
- Keywords are searched, ignoring case, inside every value of the event.
"""

import base64
import ipaddress
import itertools
import re
from typing import Any, Callable, Dict, List, Optional

from trailgrep.core.flatten import flatten

BOOKKEEPING = ("_time", "_id", "_file", "_ingest_time")
DASHES = ["-", "/", "\u2013", "\u2014", "\u2015"]


def _text(leaf: Any) -> str:
    if isinstance(leaf, bool):
        return "true" if leaf else "false"
    return str(leaf)


def _pattern(value: str) -> str:
    """A Sigma string as a regular expression body (no anchors)."""
    out = []
    i = 0
    while i < len(value):
        char = value[i]
        if char == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        if char == "*":
            out.append(".*")
        elif char == "?":
            out.append(".")
        else:
            out.append(re.escape(char))
        i += 1
    return "".join(out)


def _unescaped(value: str) -> str:
    out = []
    i = 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(value[i + 1])
            i += 2
        else:
            out.append(value[i])
            i += 1
    return "".join(out)


def _offsets(data: bytes) -> List[str]:
    forms = []
    for shift in range(3):
        encoded = base64.b64encode(b" " * shift + data).decode("ascii")
        start = (0, 2, 3)[shift]
        end = (None, -3, -2)[(len(data) + shift) % 3]
        forms.append(encoded[start:end])
    return forms


def _windash(value: str) -> List[str]:
    spots = [m.start() for m in re.finditer(r"\B[-/]\b", value)]
    if not spots:
        return [value]
    out = []
    for combo in itertools.product(DASHES, repeat=len(spots)):
        chars = list(value)
        for spot, dash in zip(spots, combo):
            chars[spot] = dash
        out.append("".join(chars))
    return out


def _expand(value: Any, modifiers: List[str]) -> List[str]:
    """The regular expression bodies one value stands for after its modifiers."""
    work: List[Any] = [value if isinstance(value, str) else _text(value)]
    is_pattern = False
    for modifier in modifiers:
        if modifier == "windash":
            work = [form for item in work for form in _windash(item)]
        elif modifier in ("utf16le", "wide"):
            work = [_unescaped(item).encode("utf-16-le") for item in work]
        elif modifier == "utf16be":
            work = [_unescaped(item).encode("utf-16-be") for item in work]
        elif modifier == "utf16":
            work = [b"\xff\xfe" + _unescaped(item).encode("utf-16-le") for item in work]
        elif modifier == "base64":
            work = [re.escape(base64.b64encode(
                item if isinstance(item, bytes) else _unescaped(item).encode()).decode())
                for item in work]
            is_pattern = True
        elif modifier == "base64offset":
            work = [re.escape(form) for item in work for form in _offsets(
                item if isinstance(item, bytes) else _unescaped(item).encode())]
            is_pattern = True
        elif modifier in ("contains", "startswith", "endswith"):
            if not is_pattern:
                work = [_pattern(item) for item in work]
                is_pattern = True
            if modifier == "contains":
                work = [".*" + item + ".*" for item in work]
            elif modifier == "startswith":
                work = [item + ".*" for item in work]
            else:
                work = [".*" + item for item in work]
    if not is_pattern:
        work = [_pattern(item) for item in work]
    return work


def _value_test(field_name: str, value: Any, modifiers: List[str],
                rename: Callable[[str], str]) -> Callable[[Dict[str, List[Any]]], bool]:
    cased = "cased" in modifiers

    def leaves(flat: Dict[str, List[Any]]) -> List[Any]:
        return flat.get(rename(field_name), [])

    if "exists" in modifiers:
        wanted = str(value).lower() == "true"
        return lambda flat: bool(leaves(flat)) == wanted
    if "re" in modifiers:
        bits = 0
        for flag, bit in (("i", re.IGNORECASE), ("m", re.MULTILINE), ("s", re.DOTALL)):
            if flag in modifiers:
                bits |= bit
        regex = re.compile(str(value), bits)
        return lambda flat: any(regex.search(_text(leaf)) for leaf in leaves(flat))
    if "cidr" in modifiers:
        network = ipaddress.ip_network(str(value), strict=False)

        def in_network(flat: Dict[str, List[Any]]) -> bool:
            for leaf in leaves(flat):
                try:
                    if ipaddress.ip_address(_text(leaf)) in network:
                        return True
                except ValueError:
                    continue
            return False
        return in_network
    for name, compare in (("gte", lambda a, b: a >= b), ("lte", lambda a, b: a <= b),
                          ("gt", lambda a, b: a > b), ("lt", lambda a, b: a < b)):
        if name in modifiers:
            def numeric(flat: Dict[str, List[Any]], compare: Any = compare) -> bool:
                for leaf in leaves(flat):
                    try:
                        number = float(leaf) if not isinstance(leaf, bool) else None
                    except (TypeError, ValueError):
                        number = None
                    if number is not None and compare(number, float(value)):
                        return True
                return False
            return numeric
    if "fieldref" in modifiers:
        def same(flat: Dict[str, List[Any]]) -> bool:
            for left in leaves(flat):
                for right in flat.get(rename(str(value)), []):
                    a, b = _text(left), _text(right)
                    if not cased:
                        a, b = a.lower(), b.lower()
                    if ("contains" in modifiers and b in a) or \
                            ("startswith" in modifiers and a.startswith(b)) or \
                            ("endswith" in modifiers and a.endswith(b)) or \
                            (not {"contains", "startswith", "endswith"} & set(modifiers)
                             and a == b):
                        return True
            return False
        return same
    if value is None:
        return lambda flat: not leaves(flat)
    shaped = any(m in modifiers for m in ("contains", "startswith", "endswith", "base64",
                                           "base64offset", "windash", "utf16le", "wide"))
    if isinstance(value, bool) and not shaped:
        wanted_text = "true" if value else "false"
        return lambda flat: any(_text(leaf).lower() == wanted_text for leaf in leaves(flat))
    if isinstance(value, (int, float)) and not shaped:
        return lambda flat: any(
            (leaf == value) if isinstance(leaf, (int, float)) and not isinstance(leaf, bool)
            else _text(leaf) == _text(value) for leaf in leaves(flat))
    regexes = [re.compile(body, re.DOTALL | (0 if cased else re.IGNORECASE))
               for body in _expand(value, modifiers)]
    return lambda flat: any(regex.fullmatch(_text(leaf)) for regex in regexes
                            for leaf in leaves(flat))


def _keyword_test(value: Any, modifiers: List[str]) -> Callable[[Dict[str, List[Any]]], bool]:
    regexes = []
    for form in (_windash(str(value)) if "windash" in modifiers else [str(value)]):
        regexes.append(re.compile(_pattern(form), re.IGNORECASE | re.DOTALL))

    def found(flat: Dict[str, List[Any]]) -> bool:
        for path, values in flat.items():
            if path in BOOKKEEPING:
                continue
            for leaf in values:
                if any(regex.search(_text(leaf)) for regex in regexes):
                    return True
        return False
    return found


def _item_test(key: str, value: Any, rename: Callable[[str], str]) -> Callable[..., bool]:
    name, _, rest = str(key).partition("|")
    modifiers = [m for m in rest.split("|") if m]
    values = value if isinstance(value, list) else [value]
    if name:
        tests = [_value_test(name, v, modifiers, rename) for v in values]
    else:
        tests = [_keyword_test(v, modifiers) for v in values]
    join = all if "all" in modifiers else any
    if "neq" in modifiers:
        return lambda flat: not join(test(flat) for test in tests)
    return lambda flat: join(test(flat) for test in tests)


def _selection_test(body: Any, rename: Callable[[str], str]) -> Callable[..., bool]:
    if isinstance(body, dict):
        tests = [_item_test(key, value, rename) for key, value in body.items()]
        return lambda flat: all(test(flat) for test in tests)
    tests = []
    for item in body:
        if isinstance(item, dict):
            tests.append(_selection_test(item, rename))
        else:
            tests.append(_keyword_test(item, []))
    return lambda flat: any(test(flat) for test in tests)


def _glob(pattern: str, names: List[str]) -> List[str]:
    if pattern == "them":
        return [name for name in names if not name.startswith("_")]
    regex = re.compile(".*".join(re.escape(piece) for piece in pattern.split("*")))
    return [name for name in names if regex.fullmatch(name)]


def _condition(text: str, truth: Dict[str, bool]) -> bool:
    """Evaluate a condition by rewriting it into a Python boolean expression."""
    words = re.findall(r"\(|\)|[^\s()]+", text)
    out = []
    i = 0
    while i < len(words):
        word = words[i]
        if word in ("(", ")", "and", "or", "not"):
            out.append(word)
        elif i + 2 < len(words) and words[i + 1] == "of":
            hits = [truth[name] for name in _glob(words[i + 2], list(truth))]
            out.append(str(all(hits) if word == "all" else any(hits)))
            i += 2
        else:
            out.append(str(truth[word]))
        i += 1
    return bool(eval(" ".join(out), {"__builtins__": {}}, {}))  # noqa: S307 - built above


def sigma_matches(rule: Dict[str, Any], event: Dict[str, Any],
                  rename: Optional[Callable[[str], str]] = None) -> bool:
    """Does `event` match the `detection` of the Sigma rule `rule`?"""
    rename = rename or (lambda name: name)
    detection = rule["detection"]
    flat = flatten(event)
    truth = {}
    for name, body in detection.items():
        if name in ("condition", "timeframe"):
            continue
        truth[str(name)] = _selection_test(body, rename)(flat)
    conditions = detection["condition"]
    if not isinstance(conditions, list):
        conditions = [conditions]
    return any(_condition(str(text).split("|")[0], truth) for text in conditions)
