"""Expression evaluator for `where`, `eval` and aggregate arguments. See
docs/spec/query-language.md, sections 3 and 7.6.

`evaluate(expr, row, now=None)` works on a dict: a table row or an event. Expressions are
compiled once into closures (`compile_expr`) and cached, so calling `evaluate` in a loop is
cheap.

Values are `None` (null), booleans, integers, floats and strings. A list is a multi-valued
value: everything except `mvcount`, `mvjoin` and `mvindex` sees its first leaf.

Null rules: a missing column is null; arithmetic with null or a non-number is null; a
comparison with null is false; `not null` is true; `and` / `or` treat null as false.
Functions never raise on bad input; they return null. The one exception is a regular
expression that does not compile, which is a QueryError.
"""

import base64
import hashlib
import json
import math
import operator
import re
import time
import urllib.parse
from datetime import timedelta
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..core.flatten import leaf_to_str
from ..core.timeutil import TimeError, from_epoch, parse_duration
from . import ast
from .errors import QueryError
from .lexer import _LARGEST
from .predicate import (
    _EPOCH, compile_predicate, instant_key, ipv4_int, ipv6_int, parse_network, parse_number,
    path_leaves, rfc3339_micros,
)

__all__ = ["evaluate", "compile_expr", "FUNCTIONS"]

Compiled = Callable[[Dict[str, Any], Any], Any]

# --------------------------------------------------------------------------- value helpers


def scalar(value: Any) -> Any:
    """First leaf of a multi-valued value; a scalar is returned as it is."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)):
        for item in value:
            item = scalar(item)
            if item is not None:
                return item
        return None
    if isinstance(value, dict):
        return None
    return str(value)


def all_leaves(value: Any) -> List[Any]:
    """Every leaf of a value, for the multi-value functions."""
    if value is None or isinstance(value, dict):
        return []
    if isinstance(value, (list, tuple)):
        out: List[Any] = []
        for item in value:
            out.extend(all_leaves(item))
        return out
    return [value if isinstance(value, (str, int, float, bool)) else str(value)]


def truthy(value: Any) -> bool:
    """Null, false, zero and the empty string are false; everything else is true."""
    value = scalar(value)
    if value is None:
        return False
    if isinstance(value, str):
        return len(value) > 0
    return bool(value)


def to_number(value: Any) -> Any:
    """A number, a numeric string as a number, or None. Booleans are not numbers."""
    kind = type(value)
    if kind is int or kind is float:
        return value
    if kind is str:
        return parse_number(value.strip())
    if kind is list or kind is tuple:
        return to_number(scalar(value))
    return None


def to_text(value: Any) -> Optional[str]:
    """The string form of a scalar (`true`, `200`, `2.5`), or None for null."""
    if type(value) is str:
        return value
    value = scalar(value)
    if value is None:
        return None
    return leaf_to_str(value)


#: The largest whole number arithmetic gives: the largest a float holds, which is the
#: limit the lexer gives a number that a query writes.
_MOST = int(_LARGEST)
_LEAST = -_MOST
_INFINITIES = (math.inf, -math.inf)


def _finite(value: Any) -> Any:
    """What arithmetic or a function worked out, or None when it is not a number: a
    float that is not finite, or a whole number beyond the largest float. Whole numbers
    have no size of their own, so without this `n * n` over and over is a number of
    millions of digits."""
    kind = type(value)
    if kind is float:
        if value != value or value in (math.inf, -math.inf):
            return None
    elif kind is int and (value > _MOST or value < _LEAST):
        return None
    return value


def compare(op: Callable[[Any, Any], bool], left: Any, right: Any) -> bool:
    """Comparison used by `== != < <= > >=` and `in()`. Null on either side is false.
    Numbers compare as numbers, and a numeric string is a number when the other side is
    one; two timestamps compare as instants, whatever their spelling (`_time` and
    `"2026-12-24T15:30:00.000+05:30"`); two other strings compare as strings; anything
    else compares by string form."""
    if left.__class__ in (list, tuple, dict):
        left = scalar(left)
    if right.__class__ in (list, tuple, dict):
        right = scalar(right)
    if left is None or right is None:
        return False
    kind_l, kind_r = type(left), type(right)
    if kind_l is str and kind_r is str:
        if len(left) >= 20 and len(right) >= 20:
            moment_l = instant_key(left)
            if moment_l is not None:
                moment_r = instant_key(right)
                if moment_r is not None:
                    return op(moment_l, moment_r)
        return op(left, right)
    num_l = kind_l is int or kind_l is float
    num_r = kind_r is int or kind_r is float
    if num_l and num_r:
        return op(left, right)
    if num_l and kind_r is str:
        number = parse_number(right.strip())
        if number is not None:
            return op(left, number)
    elif num_r and kind_l is str:
        number = parse_number(left.strip())
        if number is not None:
            return op(number, right)
    return op(leaf_to_str(left), leaf_to_str(right))


def _divide(left: Any, right: Any) -> Any:
    if right == 0:
        return None
    if type(left) is int and type(right) is int and left % right == 0:
        return left // right
    return left / right


def _modulo(left: Any, right: Any) -> Any:
    if right == 0:
        return None
    return left % right


_ARITHMETIC = {"+": operator.add, "-": operator.sub, "*": operator.mul, "/": _divide, "%": _modulo}
_COMPARISON = {
    "==": operator.eq, "=": operator.eq, "!=": operator.ne,
    "<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge,
}

# --------------------------------------------------------------------------- regex and time

_REGEX_CACHE: Dict[Tuple[str, int], "re.Pattern"] = {}
_NAMED_GROUP = re.compile(r"\(\?<([A-Za-z_][A-Za-z0-9_]*)>")
_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}


def compile_regex(pattern: str, flags: str = "") -> "re.Pattern":
    """Compile with a cache. `(?<name>...)` is accepted for `(?P<name>...)`. A pattern that
    does not compile is a QueryError."""
    bits = 0
    for flag in flags:
        if flag not in _FLAGS:
            raise QueryError("unknown regex flag %r (use i, m, s, x)" % flag)
        bits |= _FLAGS[flag]
    key = (pattern, bits)
    compiled = _REGEX_CACHE.get(key)
    if compiled is None:
        try:
            compiled = re.compile(_NAMED_GROUP.sub(r"(?P<\1>", pattern), bits)
        except (re.error, RecursionError, OverflowError) as err:
            raise QueryError("bad regular expression %r: %s" % (pattern, err))
        if len(_REGEX_CACHE) >= 2000:
            _REGEX_CACHE.clear()
        _REGEX_CACHE[key] = compiled
    return compiled


def _regex(value: Any) -> Optional["re.Pattern"]:
    if isinstance(value, re.Pattern):
        return value
    text = to_text(value)
    return None if text is None else compile_regex(text)


def time_micros(value: Any) -> Optional[int]:
    """Microseconds since the epoch for an RFC 3339 string or an epoch number (seconds, or
    milliseconds and finer by magnitude, as `core.timeutil.from_epoch` reads them)."""
    value = scalar(value)
    if isinstance(value, str):
        micros = rfc3339_micros(value)
        if micros is not None:
            return micros
        value = parse_number(value.strip())
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        delta = from_epoch(value) - _EPOCH
    except (TimeError, ValueError, OverflowError):
        return None
    return (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds


def format_micros(micros: int) -> str:
    """An instant as every result prints it, which is how the engine hands back a date
    (`core.flatten.stored_date`): RFC 3339 in UTC with `Z`, a fraction only when it is
    not zero, and then without trailing zeros. `2026-12-24T10:00:00Z`,
    `2026-12-24T10:00:05.51Z`."""
    moment = _EPOCH + timedelta(microseconds=micros)
    text = "%04d-%02d-%02dT%02d:%02d:%02d" % (
        moment.year, moment.month, moment.day, moment.hour, moment.minute, moment.second)
    if moment.microsecond:
        text += "." + ("%06d" % moment.microsecond).rstrip("0")
    return text + "Z"


# --------------------------------------------------------------------------- functions


def _fn_if(condition: Any, then: Any, otherwise: Any) -> Any:
    return then if truthy(condition) else otherwise


def _fn_coalesce(*args: Any) -> Any:
    for arg in args:
        if scalar(arg) is not None:
            return arg
    return None


def _fn_isnull(value: Any) -> bool:
    return scalar(value) is None


def _fn_lower(value: Any) -> Any:
    text = to_text(value)
    return None if text is None else text.lower()


def _fn_upper(value: Any) -> Any:
    text = to_text(value)
    return None if text is None else text.upper()


def _fn_len(value: Any) -> Any:
    text = to_text(value)
    return None if text is None else len(text)


def _fn_concat(*args: Any) -> str:
    return "".join(text for text in (to_text(arg) for arg in args) if text is not None)


def _fn_contains(value: Any, part: Any) -> Any:
    text, part = to_text(value), to_text(part)
    return None if text is None or part is None else part in text


def _fn_startswith(value: Any, prefix: Any) -> Any:
    text, prefix = to_text(value), to_text(prefix)
    return None if text is None or prefix is None else text.startswith(prefix)


def _fn_endswith(value: Any, suffix: Any) -> Any:
    text, suffix = to_text(value), to_text(suffix)
    return None if text is None or suffix is None else text.endswith(suffix)


def _fn_match(value: Any, pattern: Any) -> Any:
    text, regex = to_text(value), _regex(pattern)
    return None if text is None or regex is None else regex.search(text) is not None


def _fn_extract(value: Any, pattern: Any, group: Any = None) -> Any:
    text, regex = to_text(value), _regex(pattern)
    if text is None or regex is None:
        return None
    found = regex.search(text)
    if found is None:
        return None
    if group is None:
        return found.group(1) if regex.groups else found.group(0)
    index = to_number(group)
    try:
        return found.group(int(index) if index is not None and index == int(index) else to_text(group))
    except (IndexError, TypeError, ValueError):
        return None


def _substitute(value: Any, pattern: Any, replacement: Any, count: int) -> Any:
    text, regex, replacement = to_text(value), _regex(pattern), to_text(replacement)
    if text is None or regex is None or replacement is None:
        return None
    try:
        return regex.sub(replacement, text, count=count)
    except (re.error, IndexError) as err:
        raise QueryError("bad replacement %r: %s" % (replacement, err))


def _fn_replace(value: Any, pattern: Any, replacement: Any) -> Any:
    return _substitute(value, pattern, replacement, 0)


def _fn_replace_first(value: Any, pattern: Any, replacement: Any) -> Any:
    return _substitute(value, pattern, replacement, 1)


def _fn_tonumber(value: Any) -> Any:
    return _finite(to_number(scalar(value)))


def _fn_tostring(value: Any) -> Any:
    return to_text(value)


def round_half_up(number: Any, digits: int = 0) -> Any:
    """Round half away from zero (2.5 -> 3, -2.5 -> -3), on the decimal form of the number.
    An integer result when `digits` is zero or less."""
    if type(number) is int and digits >= 0:
        return number
    try:
        exact = Decimal(repr(number)) if type(number) is float else Decimal(number)
        rounded = exact.quantize(Decimal(1).scaleb(-digits), rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError, TypeError):
        return None
    return int(rounded) if digits <= 0 else float(rounded)


def _fn_round(value: Any, digits: Any = 0) -> Any:
    number, digits = to_number(value), to_number(digits)
    if number is None or digits is None or digits != int(digits) or abs(digits) > 300:
        return None
    return _finite(round_half_up(number, int(digits)))


def _fn_abs(value: Any) -> Any:
    number = to_number(value)
    return None if number is None else _finite(abs(number))


def _fn_floor(value: Any) -> Any:
    number = to_number(value)
    return None if number is None else _finite(math.floor(number))


def _fn_ceil(value: Any) -> Any:
    number = to_number(value)
    return None if number is None else _finite(math.ceil(number))


def _address(text: str) -> Optional[Tuple[int, int]]:
    number = ipv4_int(text)
    if number is not None:
        return 4, number
    number = ipv6_int(text)
    if number is not None:
        return 6, number
    return None


def _fn_cidrmatch(cidr: Any, address: Any) -> Any:
    network, text = parse_network(to_text(cidr)), to_text(address)
    if network is None or text is None:
        return None
    parsed = _address(text.strip())
    if parsed is None or parsed[0] != network[0]:
        return False
    return parsed[1] & network[2] == network[1]


_PRIVATE = [parse_network(text) for text in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
)]
_MAPPED_V4 = parse_network("::ffff:0:0/96")


def _fn_is_private_ip(address: Any) -> Any:
    """RFC 1918, loopback, link-local and carrier-grade NAT ranges, and the IPv6 loopback,
    unique-local and link-local ranges. Null for null, false for text that is no address."""
    text = to_text(address)
    if text is None:
        return None
    parsed = _address(text.strip())
    if parsed is None:
        return False
    version, number = parsed
    if version == 6 and number & _MAPPED_V4[2] == _MAPPED_V4[1]:
        version, number = 4, number & 0xFFFFFFFF
    return any(v == version and number & mask == base for v, base, mask in _PRIVATE)


def _fn_now() -> int:
    return int(time.time())


def _fn_in(value: Any, *options: Any) -> bool:
    return any(compare(operator.eq, value, option) for option in options)


def _fn_case(*args: Any) -> Any:
    for i in range(0, len(args) - 1, 2):
        if truthy(args[i]):
            return args[i + 1]
    return args[-1] if len(args) % 2 == 1 else None


def _fn_split(value: Any, separator: Any) -> Any:
    text, separator = to_text(value), to_text(separator)
    if text is None or separator is None:
        return None
    return text.split(separator) if separator else list(text)


def _fn_substr(value: Any, start: Any, length: Any = None) -> Any:
    text, start = to_text(value), to_number(start)
    if text is None or start is None or start != int(start):
        return None
    start = int(start)
    if start < 0:
        start = max(len(text) + start, 0)
    if length is None:
        return text[start:]
    length = to_number(length)
    if length is None or length != int(length) or length < 0:
        return None
    return text[start:start + int(length)]


def _fn_trim(value: Any) -> Any:
    text = to_text(value)
    return None if text is None else text.strip()


def _fn_urlencode(value: Any) -> Any:
    text = to_text(value)
    return None if text is None else urllib.parse.quote(text, safe="")


def _fn_urldecode(value: Any) -> Any:
    text = to_text(value)
    return None if text is None else urllib.parse.unquote(text)


def _fn_base64_decode(value: Any) -> Any:
    """Standard or URL-safe alphabet, padding optional. Bytes that are not UTF-8 come back
    as U+FFFD. Text that is not base64 is null."""
    text = to_text(value)
    if text is None:
        return None
    text = "".join(text.split()).replace("-", "+").replace("_", "/").rstrip("=")
    if len(text) % 4 == 1:
        return None
    raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    return raw.decode("utf-8", "replace")


def _fn_sha256(value: Any) -> Any:
    text = to_text(value)
    return None if text is None else hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fn_md5(value: Any) -> Any:
    text = to_text(value)
    return None if text is None else hashlib.md5(text.encode("utf-8")).hexdigest()


def _fn_entropy(value: Any) -> Any:
    """Shannon entropy in bits per character; 0.0 for the empty string."""
    text = to_text(value)
    if text is None:
        return None
    counts: Dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = float(len(text))
    return -sum(n / total * math.log2(n / total) for n in counts.values()) + 0.0


def _fn_json_extract(value: Any, path: Any) -> Any:
    """Parse `value` as JSON and follow the dotted path (object keys, array indexes). A
    scalar comes back as it is, an object or array as compact JSON text."""
    text, path = to_text(value), to_text(path)
    if text is None or path is None:
        return None
    node = json.loads(text)
    rest = path
    while rest:
        if isinstance(node, dict):
            if rest in node:
                node, rest = node[rest], ""
                continue
            key, _, rest = rest.partition(".")
            if key not in node:
                return None
            node = node[key]
        elif isinstance(node, list):
            key, _, rest = rest.partition(".")
            node = node[int(key)]
        else:
            return None
    if isinstance(node, (dict, list)):
        return json.dumps(node, separators=(",", ":"), sort_keys=True)
    return _finite(node)


def _fn_mvcount(value: Any) -> int:
    return len(all_leaves(value))


def _fn_mvjoin(value: Any, separator: Any) -> Any:
    leaves, separator = all_leaves(value), to_text(separator)
    if not leaves or separator is None:
        return None
    return separator.join(leaf_to_str(leaf) for leaf in leaves)


def _fn_mvindex(value: Any, index: Any) -> Any:
    leaves, index = all_leaves(value), to_number(index)
    if index is None or index != int(index):
        return None
    index = int(index)
    if -len(leaves) <= index < len(leaves):
        return leaves[index]
    return None


def _fn_strftime(moment: Any, layout: Any) -> Any:
    micros, layout = time_micros(moment), to_text(layout)
    if micros is None or layout is None:
        return None
    return (_EPOCH + timedelta(microseconds=micros)).strftime(layout)


def _fn_time_bucket(moment: Any, span: Any) -> Any:
    micros = time_micros(moment)
    seconds = to_number(span)
    if seconds is None:
        text = to_text(span)
        seconds = None if text is None else parse_duration(text)
    if micros is None or seconds is None:
        return None
    width = int(round(seconds * 1000000))
    if width <= 0:
        return None
    return format_micros(micros - micros % width)


def _fn_to_epoch(moment: Any) -> Any:
    micros = time_micros(moment)
    if micros is None:
        return None
    return micros // 1000000 if micros % 1000000 == 0 else micros / 1000000.0


def _safe(function: Callable[..., Any]) -> Callable[..., Any]:
    """Bad input is null, never an exception. QueryError (a bad regex) still surfaces."""

    def call(*args: Any) -> Any:
        try:
            return function(*args)
        except QueryError:
            raise
        except Exception:
            return None

    call.__name__ = function.__name__[4:]
    call.__doc__ = function.__doc__
    return call


#: name -> (callable, fewest arguments, most arguments or None for any number)
_TABLE = {
    "if": (_fn_if, 3, 3), "coalesce": (_fn_coalesce, 1, None), "isnull": (_fn_isnull, 1, 1),
    "lower": (_fn_lower, 1, 1), "upper": (_fn_upper, 1, 1), "len": (_fn_len, 1, 1),
    "concat": (_fn_concat, 1, None), "contains": (_fn_contains, 2, 2),
    "startswith": (_fn_startswith, 2, 2), "endswith": (_fn_endswith, 2, 2),
    "match": (_fn_match, 2, 2), "extract": (_fn_extract, 2, 3),
    "replace": (_fn_replace, 3, 3), "replace_first": (_fn_replace_first, 3, 3),
    "tonumber": (_fn_tonumber, 1, 1), "tostring": (_fn_tostring, 1, 1),
    "round": (_fn_round, 1, 2), "abs": (_fn_abs, 1, 1), "floor": (_fn_floor, 1, 1),
    "ceil": (_fn_ceil, 1, 1), "cidrmatch": (_fn_cidrmatch, 2, 2), "now": (_fn_now, 0, 0),
    "in": (_fn_in, 1, None), "case": (_fn_case, 1, None), "split": (_fn_split, 2, 2),
    "substr": (_fn_substr, 2, 3), "trim": (_fn_trim, 1, 1), "urlencode": (_fn_urlencode, 1, 1),
    "urldecode": (_fn_urldecode, 1, 1), "base64_decode": (_fn_base64_decode, 1, 1),
    "sha256": (_fn_sha256, 1, 1), "md5": (_fn_md5, 1, 1), "entropy": (_fn_entropy, 1, 1),
    "json_extract": (_fn_json_extract, 2, 2), "mvcount": (_fn_mvcount, 1, 1),
    "mvjoin": (_fn_mvjoin, 2, 2), "mvindex": (_fn_mvindex, 2, 2),
    "is_private_ip": (_fn_is_private_ip, 1, 1), "strftime": (_fn_strftime, 2, 2),
    "time_bucket": (_fn_time_bucket, 2, 2), "to_epoch": (_fn_to_epoch, 1, 1),
}

#: Canonical function name -> callable taking already evaluated arguments.
FUNCTIONS: Dict[str, Callable[..., Any]] = {name: _safe(row[0]) for name, row in _TABLE.items()}

# The parser maps these already; they are accepted here too so a hand-built AST may use them.
_ALIASES = {
    "math.abs": "abs", "math.ceil": "ceil", "math.floor": "floor", "math.round": "round",
    "num.parse": "tonumber", "num.to_str": "tostring", "regex.is_match": "match",
    "regex.extract": "extract", "regex.replace": "replace_first", "regex.replace_all": "replace",
    "str.concat": "concat", "str.uriencode": "urlencode", "arr.join": "mvjoin",
}
_MULTI_VALUE = frozenset(("mvcount", "mvjoin", "mvindex"))

# --------------------------------------------------------------------------- compiler


def _compile_col(name: str, every_leaf: bool = False) -> Compiled:
    leaves = path_leaves(name)
    if every_leaf:
        return lambda row, now: leaves(row)

    def column(row: Dict[str, Any], now: Any) -> Any:
        # The key as written first (a table column such as "userIdentity.arn"), then the
        # nested path.
        if name in row:
            value = row[name]
            if type(value) is str:
                return value
            value = scalar(value)
            if value is not None:
                return value
        found = leaves(row)
        return found[0] if found else None

    return column


def _compile_binary(node: ast.Binary) -> Compiled:
    op = node.op
    left, right = _compile(node.left), _compile(node.right)
    if op == "and":
        return lambda row, now: truthy(left(row, now)) and truthy(right(row, now))
    if op == "or":
        return lambda row, now: truthy(left(row, now)) or truthy(right(row, now))
    if op in _COMPARISON:
        test = _COMPARISON[op]
        return lambda row, now: compare(test, left(row, now), right(row, now))
    if op in _ARITHMETIC:
        apply = _ARITHMETIC[op]

        def arithmetic(row: Dict[str, Any], now: Any) -> Any:
            a = to_number(left(row, now))
            if a is None:
                return None
            b = to_number(right(row, now))
            if b is None:
                return None
            try:
                value = apply(a, b)
            except (ArithmeticError, ValueError):
                return None
            # What `_finite` does, here because this runs once for every record.
            kind = value.__class__
            if kind is int:
                return value if _LEAST <= value <= _MOST else None
            if kind is float and (value != value or value in _INFINITIES):
                return None
            return value

        return arithmetic
    raise QueryError("unknown operator %r in an expression" % (op,))


def _compile_call(node: ast.Call) -> Compiled:
    name = str(node.name).lower()
    name = _ALIASES.get(name, name)
    function = FUNCTIONS.get(name)
    if function is None:
        raise QueryError("unknown function %s()" % node.name)
    count = len(node.args)
    if name in _TABLE:
        low, high = _TABLE[name][1], _TABLE[name][2]
        if count < low or (high is not None and count > high):
            wanted = "%d" % low if low == high else "%d or more" % low if high is None else "%d to %d" % (low, high)
            raise QueryError("%s() takes %s arguments, not %d" % (name, wanted, count))
    args: List[Compiled] = []
    for position, arg in enumerate(node.args):
        if isinstance(arg, ast.Regex):
            args.append(_compile_regex_literal(arg))
        elif name in _MULTI_VALUE and position == 0 and isinstance(arg, ast.Col):
            args.append(_compile_col(arg.name, every_leaf=True))
        else:
            args.append(_compile(arg))
    if name == "now":
        return lambda row, now: now if now is not None else function()
    if name == "if":
        condition, then, otherwise = args
        return lambda row, now: then(row, now) if truthy(condition(row, now)) else otherwise(row, now)
    if name == "coalesce":
        def coalesce(row: Dict[str, Any], now: Any) -> Any:
            for arg in args:
                value = arg(row, now)
                if scalar(value) is not None:
                    return value
            return None

        return coalesce
    if name == "case":
        pairs = [(args[i], args[i + 1]) for i in range(0, count - 1, 2)]
        default = args[-1] if count % 2 == 1 else None

        def case(row: Dict[str, Any], now: Any) -> Any:
            for condition, value in pairs:
                if truthy(condition(row, now)):
                    return value(row, now)
            return None if default is None else default(row, now)

        return case
    keep_lists = 1 if name in _MULTI_VALUE else 0

    def call(row: Dict[str, Any], now: Any) -> Any:
        values = [arg(row, now) for arg in args]
        for i in range(keep_lists, count):
            if values[i].__class__ in (list, tuple, dict):
                values[i] = scalar(values[i])
        return function(*values)

    if count == 1 and not keep_lists:
        only = args[0]

        def call_one(row: Dict[str, Any], now: Any) -> Any:
            value = only(row, now)
            if value.__class__ in (list, tuple, dict):
                value = scalar(value)
            return function(value)

        return call_one
    return call


def _compile_regex_literal(node: ast.Regex) -> Compiled:
    holder: List[Any] = []

    def regex(row: Dict[str, Any], now: Any) -> Any:
        if not holder:
            holder.append(compile_regex(node.pattern, node.flags or ""))  # QueryError at first use
        return holder[0]

    return regex


def _compile(node: Any) -> Compiled:
    if isinstance(node, ast.Lit):
        value = node.value
        return lambda row, now: value
    if isinstance(node, ast.Col):
        return _compile_col(node.name)
    if isinstance(node, ast.Binary):
        return _compile_binary(node)
    if isinstance(node, ast.Call):
        return _compile_call(node)
    if isinstance(node, ast.Unary):
        operand = _compile(node.operand)
        if node.op == "not":
            return lambda row, now: not truthy(operand(row, now))
        if node.op == "-":
            def negate(row: Dict[str, Any], now: Any) -> Any:
                number = to_number(operand(row, now))
                return None if number is None else _finite(-number)

            return negate
        if node.op == "+":
            return lambda row, now: to_number(operand(row, now))
        raise QueryError("unknown operator %r in an expression" % (node.op,))
    if isinstance(node, ast.Match):
        predicate = compile_predicate(node.node)
        return lambda row, now: predicate(row)
    if isinstance(node, ast.Regex):
        pattern = node.pattern
        return lambda row, now: pattern  # outside a function call a regex literal is its text
    if isinstance(node, ast.Var):
        raise QueryError("$%s was not resolved to a value before evaluation" % node.name)
    if isinstance(node, ast.ToScalar):
        raise QueryError("toscalar(...) was not resolved to a value before evaluation")
    raise QueryError("cannot evaluate %r: not an expression" % (node,))


_COMPILED: Dict[int, Tuple[Any, Compiled]] = {}


def compile_expr(expr: Any) -> Compiled:
    """Compile an expression into `(row, now) -> value`. Cached by node identity; the cache
    keeps the node alive, so an identity is never reused while its entry exists."""
    entry = _COMPILED.get(id(expr))
    if entry is not None and entry[0] is expr:
        return entry[1]
    compiled = _compile(expr)
    if len(_COMPILED) >= 4096:
        _COMPILED.clear()
    _COMPILED[id(expr)] = (expr, compiled)
    return compiled


def evaluate(expr: Any, row: Dict[str, Any], now: Any = None) -> Any:
    """Evaluate an expression against a table row or an event. `now` is epoch seconds for
    `now()`; the wall clock is used when it is None."""
    return compile_expr(expr)(row, now)
