"""Field paths and option checks shared by every transform step.

Field names are dotted paths (`user.name`). A step reads an event with `get_path`, writes
with `set_path` and removes with `pop_path`. The option helpers below read a step's
options and raise `TransformError` with the option's name when one is wrong, so a
mistake is reported when the steps are compiled and never while events flow.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

Event = Dict[str, Any]
Path = Tuple[str, ...]

_MISSING = object()


class TransformError(ValueError):
    """A step is written wrongly, or a Python hook returned something unusable."""


# -- field paths ---------------------------------------------------------------------


def split_path(path: Any) -> Path:
    """`"a.b.c"` -> `("a", "b", "c")`. Raises TransformError on an empty path."""
    if not isinstance(path, str) or not path or any(not part for part in path.split(".")):
        raise TransformError("invalid field name %r" % (path,))
    return tuple(path.split("."))


def get_path(event: Event, parts: Sequence[str], default: Any = None) -> Any:
    """Return the value at a path, or `default` when any part of it is missing.

    A top-level key that itself contains dots (`{"user.name": ...}`) is found too.
    """
    node: Any = event
    for part in parts:
        if type(node) is not dict:
            break
        node = node.get(part, _MISSING)
        if node is _MISSING:
            break
    else:
        return node
    if len(parts) > 1:
        return event.get(".".join(parts), default)
    return default


def set_path(event: Event, parts: Sequence[str], value: Any) -> None:
    """Set the value at a path, creating the objects on the way."""
    node = event
    for part in parts[:-1]:
        child = node.get(part)
        if type(child) is not dict:
            child = node[part] = {}
        node = child
    node[parts[-1]] = value


def pop_path(event: Event, parts: Sequence[str], default: Any = None) -> Any:
    """Remove the value at a path and return it, or `default` when it is missing."""
    node: Any = event
    for part in parts[:-1]:
        node = node.get(part) if type(node) is dict else None
    if type(node) is dict and parts[-1] in node:
        return node.pop(parts[-1])
    if len(parts) > 1:
        return event.pop(".".join(parts), default)
    return default


def clone(value: Any) -> Any:
    """Deep copy of JSON-like data."""
    kind = type(value)
    if kind is dict:
        return {key: clone(child) for key, child in value.items()}
    if kind is list:
        return [clone(child) for child in value]
    return value


def iter_leaf_paths(value: Any, prefix: Path = ()) -> Iterator[Tuple[Path, Any]]:
    """Yield `(path, value)` for every value that is not an object, depth first.

    Lists are values here (a step that rewrites strings handles the list itself), and
    an empty object is a value too, so nothing in the event is skipped.
    """
    if type(value) is dict and value:
        for key, child in value.items():
            for item in iter_leaf_paths(child, prefix + (str(key),)):
                yield item
    elif prefix:
        yield prefix, value


def merge_into(event: Event, parts: Sequence[str], values: Dict[str, Any],
               overwrite: bool = True) -> None:
    """Merge `values` (nested) into the object at a path, keeping what else is there.

    With `overwrite=False`, a value the event already has wins.
    """
    if not parts:
        node = event
    else:
        node = get_path(event, parts)
        if type(node) is not dict:
            node = {}
            set_path(event, parts, node)
    _merge(node, values, overwrite)


def _merge(node: Dict[str, Any], values: Dict[str, Any], overwrite: bool) -> None:
    for key, value in values.items():
        current = node.get(key, _MISSING)
        if type(value) is dict and type(current) is dict:
            _merge(current, value, overwrite)
        elif current is _MISSING or current is None or overwrite:
            node[key] = value


def to_text(value: Any) -> Optional[str]:
    """The string form of a leaf: text as is, numbers as digits, booleans as true/false.

    Objects, lists and null have no string form and give None.
    """
    kind = type(value)
    if kind is str:
        return value
    if kind is bool:
        return "true" if value else "false"
    if kind is int:
        return str(value)
    if kind is float:
        return repr(value)
    return None


# -- reading step options ------------------------------------------------------------


def check_options(spec: Dict[str, Any], allowed: Sequence[str]) -> None:
    """Refuse an option the step does not have, so a typing mistake is not ignored."""
    for name in spec:
        if name != "type" and name != "when" and name not in allowed:
            if not allowed:
                raise TransformError("unknown option %r (this step takes no options)" % (name,))
            raise TransformError("unknown option %r (this step takes: %s)"
                                 % (name, ", ".join(allowed)))


def target_path(spec: Dict[str, Any], name: str, default: Any = _MISSING) -> Path:
    """Read a path option that a step writes to. Reserved names are refused."""
    value = spec.get(name, default)
    if value is _MISSING or value is None:
        raise TransformError("missing %r" % (name,))
    try:
        parts = split_path(value)
    except TransformError:
        raise TransformError("%r: invalid field name %r" % (name, value))
    if parts[0].startswith("_"):
        raise TransformError("%r: names starting with _ are reserved" % (value,))
    return parts


def optional_target(spec: Dict[str, Any], name: str) -> Optional[Path]:
    """A path option that may be left out (None then)."""
    if spec.get(name) is None:
        return None
    return target_path(spec, name)


def source_path(spec: Dict[str, Any], name: str, default: Any = _MISSING) -> Path:
    """Read a path option that a step reads from."""
    value = spec.get(name, default)
    if value is _MISSING or value is None:
        raise TransformError("missing %r" % (name,))
    try:
        return split_path(value)
    except TransformError:
        raise TransformError("%r: invalid field name %r" % (name, value))


def path_list(spec: Dict[str, Any], name: str, required: bool = True) -> List[Path]:
    """Read an option that lists field paths. One name may be given as plain text."""
    value = spec.get(name)
    if value is None and not required:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)) or not value:
        raise TransformError("%r must be a list of field names" % (name,))
    out = []
    for item in value:
        try:
            out.append(split_path(item))
        except TransformError:
            raise TransformError("%r: invalid field name %r" % (name, item))
    return out


def choice(spec: Dict[str, Any], name: str, allowed: Sequence[str], default: str) -> str:
    """Read an option that must be one of a few words."""
    value = spec.get(name, default)
    if value not in allowed:
        raise TransformError("%r must be one of %s, not %r" % (name, ", ".join(allowed), value))
    return value


def boolean(spec: Dict[str, Any], name: str, default: bool) -> bool:
    value = spec.get(name, default)
    if type(value) is not bool:
        raise TransformError("%r must be true or false, not %r" % (name, value))
    return value


def integer(spec: Dict[str, Any], name: str, default: Any = _MISSING,
            minimum: Optional[int] = None, maximum: Optional[int] = None) -> int:
    value = spec.get(name, default)
    if value is _MISSING:
        raise TransformError("missing %r" % (name,))
    if type(value) is not int:
        raise TransformError("%r must be a whole number, not %r" % (name, value))
    if minimum is not None and value < minimum:
        raise TransformError("%r must be at least %d, not %r" % (name, minimum, value))
    if maximum is not None and value > maximum:
        raise TransformError("%r must be at most %d, not %r" % (name, maximum, value))
    return value


def number(spec: Dict[str, Any], name: str, default: Any = _MISSING,
           minimum: Optional[float] = None, maximum: Optional[float] = None) -> float:
    value = spec.get(name, default)
    if value is _MISSING:
        raise TransformError("missing %r" % (name,))
    if type(value) not in (int, float) or value != value:
        raise TransformError("%r must be a number, not %r" % (name, value))
    if minimum is not None and value < minimum:
        raise TransformError("%r must be at least %s, not %r" % (name, minimum, value))
    if maximum is not None and value > maximum:
        raise TransformError("%r must be at most %s, not %r" % (name, maximum, value))
    return float(value)


def text(spec: Dict[str, Any], name: str, default: Any = _MISSING,
         allow_empty: bool = False) -> str:
    value = spec.get(name, default)
    if value is _MISSING:
        raise TransformError("missing %r" % (name,))
    if not isinstance(value, str) or (not value and not allow_empty):
        raise TransformError("%r must be text, not %r" % (name, value))
    return value


def text_list(spec: Dict[str, Any], name: str, required: bool = True) -> List[str]:
    value = spec.get(name)
    if value is None and not required:
        return []
    if isinstance(value, str):
        value = [value]
    if (not isinstance(value, (list, tuple)) or not value
            or any(not isinstance(item, str) or not item for item in value)):
        raise TransformError("%r must be a list of text values" % (name,))
    return list(value)


def regex(spec: Dict[str, Any], name: str, default: Any = _MISSING,
          flags: int = 0) -> "re.Pattern[str]":
    """Compile a regular expression option; a bad one names the option."""
    value = spec.get(name, default)
    if value is _MISSING:
        raise TransformError("missing %r" % (name,))
    if not isinstance(value, str) or not value:
        raise TransformError("%r must be a regular expression, not %r" % (name, value))
    try:
        return re.compile(value, flags)
    except re.error as err:
        raise TransformError("%r: invalid regular expression %r: %s" % (name, value, err))
