"""Transform steps that compute, keep, drop and reshape: `set`, `filter`, `drop`,
`convert`, `lowercase`, `uppercase`, `coalesce`, `flatten`, `truncate`, `sample`,
`dedupe`. Each builder checks its options once and returns `step(event, metadata)`.

A step never raises on what an event holds. A value it cannot use is left as it is.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Tuple

from trailgrep.core import TimeError, parse_time

from . import fields as opt
from .exprs import FAILED, compile_expression, text_size, truthy
from .fields import Event, TransformError, get_path, pop_path, set_path, to_text
from .timestamps import TIME_FIELD, parse_timestamp

Step = Callable[[Event, Dict[str, Any]], Any]
_MISSING = object()
#: A `set` step does not write a value larger than this many characters.
MAX_SET_CHARS = 1024 * 1024


# -- set, filter, drop ---------------------------------------------------------------


def build_set(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("field", "expression", "fields", "if_null"))
    pairs: List[Tuple[Tuple[str, ...], Callable[[Event], Any]]] = []
    if "fields" in spec:
        if "field" in spec or "expression" in spec:
            raise TransformError("give 'fields', or 'field' with 'expression', not both")
        mapping = spec["fields"]
        if not isinstance(mapping, dict) or not mapping:
            raise TransformError("'fields' must map field names to expressions")
        for name, source in mapping.items():
            pairs.append((opt.target_path({"fields": name}, "fields"),
                          compile_expression(source, "fields.%s" % (name,))))
    else:
        pairs.append((opt.target_path(spec, "field"),
                      compile_expression(spec.get("expression"), "expression")))
    if_null = opt.choice(spec, "if_null", ("skip", "remove", "set"), "skip")

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        for parts, evaluate in pairs:
            value = evaluate(event)
            if value is FAILED:
                continue
            if value is None:
                if if_null == "remove":
                    pop_path(event, parts)
                elif if_null == "set":
                    set_path(event, parts, None)
                continue
            if type(value) is tuple:
                value = list(value)
            if type(value) in (str, list) and text_size(value) > MAX_SET_CHARS:
                continue  # too large to be a field: leave the event as it was
            set_path(event, parts, value)
        return event

    return step


def build_filter(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("expression",))
    evaluate = compile_expression(spec.get("expression"), "expression")

    def step(event: Event, metadata: Dict[str, Any]) -> Optional[Event]:
        value = evaluate(event)
        # An expression that fails on this event must not lose the event.
        return event if value is FAILED or truthy(value) else None

    return step


def build_drop(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("expression",))
    evaluate = compile_expression(spec.get("expression"), "expression")

    def step(event: Event, metadata: Dict[str, Any]) -> Optional[Event]:
        return None if truthy(evaluate(event)) else event

    return step


# -- convert -------------------------------------------------------------------------

_TRUE = frozenset(("true", "yes", "y", "on", "1", "t"))
_FALSE = frozenset(("false", "no", "n", "off", "0", "f"))


def _to_float(value: Any) -> Any:
    kind = type(value)
    if kind is bool:
        return 1.0 if value else 0.0
    if kind is int or kind is float:
        number = float(value)
    elif kind is str:
        text = value.strip()
        if not text or "_" in text or text.lstrip("+-")[:1].lower() in ("n", "i"):
            return _MISSING  # Python would read 1_000, nan and inf; a log does not mean them
        try:
            number = float(text)
        except ValueError:
            return _MISSING
    else:
        return _MISSING
    return number if math.isfinite(number) else _MISSING


_INT_LIMIT = 1 << 63  # the search engine stores whole numbers in 64 bits


def _to_int(value: Any) -> Any:
    kind = type(value)
    if kind is bool:
        return 1 if value else 0
    if kind is int:
        return value
    number: Any = _MISSING
    if kind is str:
        text = value.strip()
        if text and "_" not in text and len(text) <= 40:
            try:
                if text.lower().lstrip("+-").startswith("0x"):
                    number = int(text, 16)
                else:
                    number = int(text, 10)
            except ValueError:
                pass
    if number is _MISSING:
        number = _to_float(value)
        if number is _MISSING:
            return _MISSING
        number = int(number)
    return number if -_INT_LIMIT <= number < _INT_LIMIT else _MISSING


def _to_number(value: Any) -> Any:
    if type(value) in (int, float) and type(value) is not bool:
        return value if math.isfinite(value) else _MISSING
    number = _to_float(value)
    if number is _MISSING:
        return _MISSING
    if type(value) is str and not any(ch in value for ch in ".eE"):
        return _to_int(value)
    return number


def _to_bool(value: Any) -> Any:
    kind = type(value)
    if kind is bool:
        return value
    if kind is int or kind is float:
        return True if value == 1 else False if value == 0 else _MISSING
    if kind is str:
        text = value.strip().lower()
        return True if text in _TRUE else False if text in _FALSE else _MISSING
    return _MISSING


def _to_string(value: Any) -> Any:
    if value is None:
        return _MISSING
    text = to_text(value)
    if text is not None:
        return text
    try:
        return json.dumps(value, separators=(",", ":"), sort_keys=True)
    except (TypeError, ValueError):
        return _MISSING


def _to_timestamp(value: Any) -> Any:
    found = parse_timestamp(value)
    return _MISSING if found is None else found


CONVERTERS: Dict[str, Callable[[Any], Any]] = {
    "int": _to_int, "float": _to_float, "number": _to_number, "bool": _to_bool,
    "string": _to_string, "timestamp": _to_timestamp,
}


def build_convert(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("fields", "on_error"))
    mapping = spec.get("fields")
    if not isinstance(mapping, dict) or not mapping:
        raise TransformError("'fields' must map field names to types (%s)"
                             % (", ".join(CONVERTERS),))
    plan = []
    for name, kind in mapping.items():
        if kind not in CONVERTERS:
            raise TransformError("'fields': unknown type %r for %s (use one of %s)"
                                 % (kind, name, ", ".join(CONVERTERS)))
        plan.append((opt.target_path({"fields": name}, "fields"), CONVERTERS[kind],
                     kind != "string"))
    on_error = opt.choice(spec, "on_error", ("keep", "remove"), "keep")

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        for parts, converter, each in plan:
            value = get_path(event, parts, _MISSING)
            if value is _MISSING or value is None:
                continue
            if each and type(value) is list:
                converted: Any = [converter(item) for item in value]
                if any(item is _MISSING for item in converted):
                    converted = _MISSING
            else:
                converted = converter(value)
            if converted is _MISSING:
                if on_error == "remove":
                    pop_path(event, parts)
                continue
            set_path(event, parts, converted)
        return event

    return step


# -- lowercase, uppercase, coalesce --------------------------------------------------


def _build_case(spec: Dict[str, Any], change: Callable[[str], str]) -> Step:
    opt.check_options(spec, ("fields",))
    paths = opt.path_list(spec, "fields")

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        for parts in paths:
            value = get_path(event, parts)
            if type(value) is str:
                set_path(event, parts, change(value))
            elif type(value) is list:
                set_path(event, parts,
                         [change(item) if type(item) is str else item for item in value])
        return event

    return step


def build_lowercase(spec: Dict[str, Any], context: Any) -> Step:
    return _build_case(spec, str.lower)


def build_uppercase(spec: Dict[str, Any], context: Any) -> Step:
    return _build_case(spec, str.upper)


def _has_value(value: Any) -> bool:
    return value is not None and value != "" and value != [] and value != {}


def build_coalesce(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("fields", "target", "default"))
    paths = opt.path_list(spec, "fields")
    target = opt.target_path(spec, "target")
    default = spec.get("default")
    if type(default) in (dict, list):
        raise TransformError("'default' must be text, a number or true/false")

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        for parts in paths:
            value = get_path(event, parts)
            if _has_value(value):
                set_path(event, target, opt.clone(value))
                return event
        if default is not None and not _has_value(get_path(event, target)):
            set_path(event, target, default)
        return event

    return step


# -- flatten, truncate ---------------------------------------------------------------


def _flatten_into(out: Dict[str, Any], value: Dict[str, Any], prefix: str, separator: str,
                  depth: Optional[int]) -> None:
    for key, child in value.items():
        name = prefix + separator + str(key) if prefix else str(key)
        if type(child) is dict and child and (depth is None or depth > 0):
            _flatten_into(out, child, name, separator, None if depth is None else depth - 1)
        elif name not in out:
            out[name] = child


def build_flatten(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("field", "separator", "depth"))
    field = opt.optional_target(spec, "field")
    separator = opt.text(spec, "separator", "_")
    if "." in separator:
        raise TransformError("'separator' may not contain a dot: a dotted name is a nested "
                             "field already")
    depth = None if spec.get("depth") is None else opt.integer(spec, "depth", minimum=1)

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        if field is not None:
            value = get_path(event, field)
            if type(value) is dict:
                flat: Dict[str, Any] = {}
                _flatten_into(flat, value, "", separator, depth)
                set_path(event, field, flat)
            return event
        nested = [key for key, value in event.items()
                  if type(value) is dict and value and key[:1] != "_"]
        for key in nested:
            flat = {}
            _flatten_into(flat, event.pop(key), key, separator,
                          None if depth is None else depth - 1)
            for name, value in flat.items():
                if name not in event:
                    event[name] = value
        return event

    return step


def _truncate_all(value: Any, limit: int, keep: int, suffix: str) -> Any:
    kind = type(value)
    if kind is str:
        return value[:keep] + suffix if len(value) > limit else value
    if kind is dict:
        for key, child in value.items():
            if type(child) in (str, dict, list):
                value[key] = _truncate_all(child, limit, keep, suffix)
        return value
    if kind is list:
        return [_truncate_all(child, limit, keep, suffix) for child in value]
    return value


def build_truncate(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("fields", "max_chars", "suffix"))
    everything = spec.get("fields") == "*"
    paths = [] if everything else opt.path_list(spec, "fields")
    limit = opt.integer(spec, "max_chars", minimum=1)
    suffix = opt.text(spec, "suffix", "", allow_empty=True)
    if len(suffix) >= limit:
        raise TransformError("'suffix' must be shorter than 'max_chars'")
    keep = limit - len(suffix)

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        if everything:
            for key, value in event.items():
                if key[:1] != "_" and type(value) in (str, dict, list):
                    event[key] = _truncate_all(value, limit, keep, suffix)
            return event
        for parts in paths:
            value = get_path(event, parts)
            if type(value) in (str, dict, list):
                set_path(event, parts, _truncate_all(value, limit, keep, suffix))
        return event

    return step


# -- sample, dedupe ------------------------------------------------------------------


def _key_text(value: Any) -> Optional[str]:
    """A stable text for any value, or None for a missing one."""
    if value is None:
        return None
    text = to_text(value)
    if text is not None:
        return text
    try:
        return json.dumps(value, separators=(",", ":"), sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(value)


def build_sample(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("rate", "key", "keep_when", "seed"))
    rate = opt.number(spec, "rate", minimum=0.0, maximum=1.0)
    if rate == 0.0:
        raise TransformError("'rate' must be above 0 (use a drop step to drop everything)")
    key = None if spec.get("key") is None else opt.source_path(spec, "key")
    keep_when = None
    if spec.get("keep_when") is not None:
        keep_when = compile_expression(spec["keep_when"], "keep_when")
    seed = spec.get("seed")
    if seed is not None and type(seed) is not int:
        raise TransformError("'seed' must be a whole number")
    rng = random.Random(seed)
    threshold = int(rate * (1 << 64))

    def step(event: Event, metadata: Dict[str, Any]) -> Optional[Event]:
        if keep_when is not None and truthy(keep_when(event)):
            return event
        if key is not None:
            text = _key_text(get_path(event, key))
            if text is not None:
                # The same key always gets the same answer, so a session or a request
                # is kept whole or dropped whole.
                digest = hashlib.blake2b(text.encode("utf-8", "surrogatepass"),
                                         digest_size=8).digest()
                return event if int.from_bytes(digest, "big") < threshold else None
        return event if rng.random() < rate else None

    return step


def build_dedupe(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("fields", "window_seconds", "max_keys", "time_field"))
    paths = opt.path_list(spec, "fields")
    window = opt.number(spec, "window_seconds", minimum=0.001)
    max_keys = opt.integer(spec, "max_keys", 100000, minimum=1, maximum=10000000)
    time_field = opt.source_path(spec, "time_field", TIME_FIELD)
    seen: "OrderedDict[bytes, float]" = OrderedDict()
    time_cache: Dict[Any, Optional[float]] = {}

    def event_time(event: Event) -> float:
        value = get_path(event, time_field)
        if type(value) in (str, int, float):
            found = time_cache.get(value, _MISSING)
            if found is _MISSING:
                if len(time_cache) >= 4096:
                    time_cache.clear()
                stamp = parse_timestamp(value)
                try:
                    found = None if stamp is None else parse_time(stamp).timestamp()
                except (TimeError, ValueError, OverflowError):
                    found = None
                time_cache[value] = found
            if found is not None:
                return found  # type: ignore
        return time.time()

    def step(event: Event, metadata: Dict[str, Any]) -> Optional[Event]:
        texts = []
        present = False
        for parts in paths:
            text = _key_text(get_path(event, parts))
            if text is None:
                texts.append("\x00")
            else:
                present = True
                texts.append(text)
        if not present:
            return event  # nothing to compare: never treat such events as duplicates
        digest = hashlib.blake2b("\x1f".join(texts).encode("utf-8", "surrogatepass"),
                                 digest_size=16).digest()
        now = event_time(event)
        last = seen.get(digest)
        if last is not None and abs(now - last) < window:
            return None
        seen[digest] = now
        seen.move_to_end(digest)
        if len(seen) > max_keys:
            seen.popitem(last=False)  # forget the key that was kept longest ago
        return event

    step.seen = seen  # type: ignore[attr-defined]
    return step


BUILDERS = {
    "set": build_set, "filter": build_filter, "drop": build_drop, "convert": build_convert,
    "lowercase": build_lowercase, "uppercase": build_uppercase, "coalesce": build_coalesce,
    "flatten": build_flatten, "truncate": build_truncate, "sample": build_sample,
    "dedupe": build_dedupe,
}
