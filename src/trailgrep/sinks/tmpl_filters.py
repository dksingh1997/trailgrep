"""Filters for alert templates: `{{ value | name(args) }}`."""

import json
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List
from urllib.parse import quote

from .errors import TemplateError
from .tmpl_expr import MISSING, to_text, truthy


class JsonText(str):
    """Text that is already JSON. A JSON-mode template embeds it without quoting."""


def _items(value: Any) -> List[Any]:
    if value is None or value is MISSING:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _int(value: Any, name: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        raise TemplateError("filter %s needs a whole number, got %r" % (name, to_text(value)))


def f_default(value: Any, fallback: Any = "") -> Any:
    return value if truthy(value) or value is False or value == 0 else fallback


def f_upper(value: Any) -> str:
    return to_text(value).upper()


def f_lower(value: Any) -> str:
    return to_text(value).lower()


def f_capitalize(value: Any) -> str:
    text = to_text(value)
    return text[:1].upper() + text[1:]


def f_title(value: Any) -> str:
    return to_text(value).title()


def f_trim(value: Any) -> str:
    return to_text(value).strip()


def f_truncate(value: Any, length: Any = 200, suffix: Any = "...") -> str:
    """At most `length` characters, counting the suffix that marks the cut."""
    text = to_text(value)
    limit = max(0, _int(length, "truncate"))
    if len(text) <= limit:
        return text
    suffix = to_text(suffix)
    if limit <= len(suffix):
        return text[:limit]
    return text[: limit - len(suffix)] + suffix


def f_join(value: Any, separator: Any = ", ") -> str:
    return to_text(separator).join(to_text(item) for item in _items(value))


def f_json(value: Any, indent: Any = None) -> JsonText:
    if value is MISSING:
        value = None
    spacing = None if indent in (None, MISSING, "") else _int(indent, "json")
    separators = (",", ":") if spacing is None else (",", ": ")
    return JsonText(json.dumps(value, sort_keys=True, indent=spacing, separators=separators,
                               ensure_ascii=False, default=str))


def f_length(value: Any) -> int:
    if value is None or value is MISSING:
        return 0
    if isinstance(value, (str, list, tuple, dict)):
        return len(value)
    return len(to_text(value))


def f_first(value: Any) -> Any:
    items = _items(value)
    return items[0] if items else MISSING


def f_last(value: Any) -> Any:
    items = _items(value)
    return items[-1] if items else MISSING


def f_limit(value: Any, count: Any = 10) -> Any:
    count = max(0, _int(count, "limit"))
    if isinstance(value, str):
        return value[:count]
    return _items(value)[:count]


def f_replace(value: Any, old: Any, new: Any = "") -> str:
    old = to_text(old)
    return to_text(value).replace(old, to_text(new)) if old else to_text(value)


def f_unique(value: Any) -> List[Any]:
    seen = []  # type: List[Any]
    for item in _items(value):
        if item not in seen:
            seen.append(item)
    return seen


def f_sort(value: Any) -> List[Any]:
    return sorted(_items(value), key=to_text)


def f_keys(value: Any) -> List[Any]:
    return sorted(value) if isinstance(value, dict) else []


def f_round(value: Any, digits: Any = 0) -> Any:
    try:
        number = round(float(value), _int(digits, "round"))
    except (TypeError, ValueError):
        return value
    return int(number) if float(number).is_integer() else number


def f_int(value: Any) -> Any:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return MISSING


def f_string(value: Any) -> str:
    return to_text(value)


def f_urlencode(value: Any) -> str:
    return quote(to_text(value), safe="")


def parse_time(value: Any) -> datetime:
    """An RFC 3339 string, or epoch seconds or milliseconds, as an aware UTC datetime."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, bool):
        raise ValueError("not a time")
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 1e11:  # milliseconds
            seconds /= 1000.0
        return datetime.fromtimestamp(seconds, timezone.utc)
    text = to_text(value).strip()
    if not text:
        raise ValueError("not a time")
    if text.replace(".", "", 1).isdigit():
        return parse_time(float(text))
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    head, sep, tail = text.partition(".")
    if sep:  # Python 3.9 accepts only 3 or 6 fractional digits
        digits = ""
        while tail and tail[0].isdigit():
            digits, tail = digits + tail[0], tail[1:]
        text = "%s.%s%s" % (head, (digits + "000000")[:6], tail)
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def f_date(value: Any, pattern: Any = "%Y-%m-%d %H:%M:%S UTC") -> str:
    """Format a time in UTC with `strftime` codes. An unreadable time is left as it is."""
    try:
        return parse_time(value).strftime(to_text(pattern))
    except (ValueError, OverflowError, OSError):
        return to_text(value)


def f_mask(value: Any, keep: Any = 4) -> str:
    """Show only the last `keep` characters; the rest become `*`."""
    text = to_text(value)
    keep = max(0, _int(keep, "mask"))
    if len(text) <= keep:
        return "*" * len(text)
    return "*" * (len(text) - keep) + (text[-keep:] if keep else "")


FILTERS = {
    "default": f_default,
    "upper": f_upper,
    "lower": f_lower,
    "capitalize": f_capitalize,
    "title": f_title,
    "trim": f_trim,
    "truncate": f_truncate,
    "join": f_join,
    "json": f_json,
    "length": f_length,
    "count": f_length,
    "first": f_first,
    "last": f_last,
    "limit": f_limit,
    "replace": f_replace,
    "unique": f_unique,
    "sort": f_sort,
    "keys": f_keys,
    "round": f_round,
    "int": f_int,
    "string": f_string,
    "urlencode": f_urlencode,
    "date": f_date,
    "mask": f_mask,
}  # type: Dict[str, Callable[..., Any]]


def apply_filter(name: str, value: Any, args: List[Any]) -> Any:
    function = FILTERS.get(name)
    if function is None:
        raise TemplateError("unknown filter %r (known: %s)" % (name, ", ".join(sorted(FILTERS))))
    try:
        return function(value, *args)
    except TypeError:
        raise TemplateError("filter %r got the wrong number of arguments" % name)
