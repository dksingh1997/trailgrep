"""SCIM filters (RFC 7644 section 3.4.2.2) and PATCH operations (section 3.5.2).

Supported filter grammar:

    filter := term ( "or" term )*
    term   := factor ( "and" factor )*
    factor := "not" "(" filter ")" | "(" filter ")" | attr "pr" | attr op value
    op     := eq | ne | co | sw | ew | gt | ge | lt | le
    attr   := name ( "." name )?  |  name "[" filter "]" ( "." name )?
    value  := "string" | true | false | null | number

Attribute names and string comparisons are case-insensitive, as SCIM's core attributes
are. A filter on a multi-valued attribute is true when any of its items matches.
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

_TOKEN = re.compile(r'\s*(?:("(?:[^"\\]|\\.)*")|([()\[\]])|([^\s()\[\]"]+))')
_OPS = ("eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le")
_SCHEMA_PREFIX = re.compile(r"^urn:ietf:params:scim:schemas:[a-z0-9:.]+:", re.IGNORECASE)


class ScimProblem(Exception):
    """A request fault that maps to a SCIM error response."""

    def __init__(self, status: int, detail: str, scim_type: Optional[str] = None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.scim_type = scim_type


def _tokens(text: str) -> List[Tuple[str, Any]]:
    out = []  # type: List[Tuple[str, Any]]
    position = 0
    while position < len(text):
        if text[position:].strip() == "":
            break
        match = _TOKEN.match(text, position)
        if not match:
            raise ScimProblem(400, "filter cannot be read", "invalidFilter")
        position = match.end()
        if match.group(1) is not None:
            try:
                out.append(("str", json.loads(match.group(1))))
            except ValueError:
                raise ScimProblem(400, "filter has a malformed string", "invalidFilter")
        elif match.group(2) is not None:
            out.append((match.group(2), None))
        else:
            out.append(("word", match.group(3)))
    return out


class _Parser:
    def __init__(self, text: str):
        if not isinstance(text, str) or len(text) > 2000:
            raise ScimProblem(400, "filter is missing or too long", "invalidFilter")
        self.items = _tokens(text)
        self.at = 0

    def peek(self) -> Tuple[str, Any]:
        return self.items[self.at] if self.at < len(self.items) else ("end", None)

    def take(self) -> Tuple[str, Any]:
        item = self.peek()
        self.at += 1
        return item

    def word(self, *names: str) -> bool:
        kind, value = self.peek()
        if kind == "word" and value.lower() in names:
            self.at += 1
            return True
        return False

    def parse(self) -> Any:
        node = self.either()
        if self.peek()[0] != "end":
            raise ScimProblem(400, "filter has unexpected text at the end", "invalidFilter")
        return node

    def either(self) -> Any:
        node = self.both()
        while self.word("or"):
            node = ("or", node, self.both())
        return node

    def both(self) -> Any:
        node = self.factor()
        while self.word("and"):
            node = ("and", node, self.factor())
        return node

    def factor(self) -> Any:
        if self.word("not"):
            if self.take()[0] != "(":
                raise ScimProblem(400, "filter: not must be followed by (", "invalidFilter")
            node = self.either()
            self.close(")")
            return ("not", node)
        if self.peek()[0] == "(":
            self.take()
            node = self.either()
            self.close(")")
            return node
        kind, name = self.take()
        if kind != "word":
            raise ScimProblem(400, "filter needs an attribute name", "invalidFilter")
        inner = None
        if self.peek()[0] == "[":
            self.take()
            inner = self.either()
            self.close("]")
            kind2, tail = self.peek()
            if kind2 == "word" and tail.startswith("."):
                self.take()
                name += tail
        path = _attr_path(name)
        if self.word("pr"):
            return ("pr", path, inner)
        kind, op = self.take()
        if kind != "word" or op.lower() not in _OPS:
            if inner is not None and kind == "end":
                self.at -= 1
                return ("pr", path, inner)
            raise ScimProblem(400, "filter has an unknown operator", "invalidFilter")
        kind, value = self.take()
        if kind == "word":
            lowered = value.lower()
            if lowered in ("true", "false"):
                value = lowered == "true"
            elif lowered == "null":
                value = None
            else:
                try:
                    value = float(value) if "." in value else int(value)
                except ValueError:
                    raise ScimProblem(400, "filter value must be quoted", "invalidFilter")
        elif kind != "str":
            raise ScimProblem(400, "filter needs a value after the operator", "invalidFilter")
        return ("cmp", path, op.lower(), value, inner)

    def close(self, bracket: str) -> None:
        if self.take()[0] != bracket:
            raise ScimProblem(400, "filter is missing %s" % bracket, "invalidFilter")


def _attr_path(name: str) -> Tuple[str, ...]:
    name = _SCHEMA_PREFIX.sub("", name)
    parts = tuple(part.lower() for part in name.split("."))
    if len(parts) > 2 or parts[0] == "password" or not all(
            re.match(r"^[a-z$][a-z0-9_$-]*\Z", part) for part in parts):
        raise ScimProblem(400, "filter names an attribute that cannot be used: %s"
                          % name[:60], "invalidFilter")
    return parts


def parse_filter(text: str) -> Any:
    return _Parser(text).parse()


def _lookup(resource: Any, name: str) -> Any:
    if isinstance(resource, dict):
        for key, value in resource.items():
            if key.lower() == name:
                return value
    return None


def _values(resource: Any, path: Tuple[str, ...], inner: Any) -> List[Any]:
    """Every value the attribute path yields; multi-valued attributes fan out."""
    first = _lookup(resource, path[0])
    items = first if isinstance(first, list) else [first]
    if inner is not None:
        items = [item for item in items if matches(inner, item)]
    if len(path) == 1:
        if inner is None and isinstance(first, list):
            return [item.get("value") if isinstance(item, dict) else item for item in items]
        return items
    return [_lookup(item, path[1]) for item in items]


def _compare(have: Any, op: str, want: Any) -> bool:
    if isinstance(have, str) and isinstance(want, str):
        left, right = have.casefold(), want.casefold()
        if op == "co":
            return right in left
        if op == "sw":
            return left.startswith(right)
        if op == "ew":
            return left.endswith(right)
    else:
        left, right = have, want
        if op in ("co", "sw", "ew"):
            return False
    if op == "eq":
        return left == right and type(left) == type(right) or (
            isinstance(left, (int, float)) and isinstance(right, (int, float))
            and not isinstance(left, bool) and not isinstance(right, bool) and left == right)
    if op == "ne":
        return not _compare(have, "eq", want)
    if left is None or right is None or isinstance(left, bool) != isinstance(right, bool):
        return False
    try:
        if op == "gt":
            return left > right
        if op == "ge":
            return left >= right
        if op == "lt":
            return left < right
        return left <= right
    except TypeError:
        return False


def matches(node: Any, resource: Any) -> bool:
    """Evaluate a parsed filter against a SCIM resource (or one multi-valued item)."""
    kind = node[0]
    if kind == "or":
        return matches(node[1], resource) or matches(node[2], resource)
    if kind == "and":
        return matches(node[1], resource) and matches(node[2], resource)
    if kind == "not":
        return not matches(node[1], resource)
    if kind == "pr":
        return any(value not in (None, "", [], {}) for value in _values(resource, node[1], node[2]))
    _, path, op, want, inner = node
    values = _values(resource, path, inner)
    if op == "ne":
        return all(_compare(value, op, want) for value in values)
    return any(_compare(value, op, want) for value in values)


_PATH = re.compile(r"^([A-Za-z$][\w$:.\-]*?)(?:\[(.+)\])?(?:\.([A-Za-z$][\w$-]*))?\Z")


def parse_path(path: str) -> Tuple[str, Any, Optional[str]]:
    """(attribute, filter on its items or None, sub-attribute or None) of a PATCH path."""
    if not isinstance(path, str) or not path.strip():
        raise ScimProblem(400, "PATCH path is empty", "invalidPath")
    text = _SCHEMA_PREFIX.sub("", path.strip())
    match = _PATH.match(text)
    if not match:
        raise ScimProblem(400, "PATCH path cannot be read: %s" % path[:80], "invalidPath")
    attribute, condition, sub = match.groups()
    if condition is None and sub is None and "." in attribute:
        attribute, sub = attribute.split(".", 1)
    try:
        inner = parse_filter(condition) if condition else None
    except ScimProblem:
        raise ScimProblem(400, "PATCH path has a filter that cannot be read", "invalidPath")
    return attribute, inner, sub


def _key(resource: Dict[str, Any], name: str) -> str:
    """The key under which `name` is (or should be) stored, ignoring case."""
    for key in resource:
        if key.lower() == name.lower():
            return key
    return name


def _merge_items(current: Any, value: Any) -> List[Any]:
    items = list(current) if isinstance(current, list) else []
    for item in (value if isinstance(value, list) else [value]):
        ident = item.get("value") if isinstance(item, dict) else item
        if not any((have.get("value") if isinstance(have, dict) else have) == ident
                   for have in items):
            items.append(item)
    return items


def apply_patch(resource: Dict[str, Any], operations: Any, multi_valued: Tuple[str, ...]) -> Dict[str, Any]:
    """Apply PATCH operations to a copy of a SCIM resource and return it.

    multi_valued: lower-case names of the resource's multi-valued attributes.
    """
    if not isinstance(operations, list) or not operations:
        raise ScimProblem(400, "PATCH needs a non-empty Operations list", "invalidSyntax")
    result = json.loads(json.dumps(resource))
    for operation in operations:
        if not isinstance(operation, dict) or not isinstance(operation.get("op"), str):
            raise ScimProblem(400, "each PATCH operation needs an op", "invalidSyntax")
        op = operation["op"].lower()
        if op not in ("add", "replace", "remove"):
            raise ScimProblem(400, "PATCH op must be add, replace or remove", "invalidSyntax")
        path = operation.get("path")
        value = operation.get("value")
        if path is None:
            if op == "remove":
                raise ScimProblem(400, "remove needs a path", "noTarget")
            if not isinstance(value, dict):
                raise ScimProblem(400, "%s without a path needs an object value" % op,
                                  "invalidValue")
            for name, item in value.items():
                bare = _SCHEMA_PREFIX.sub("", name)
                key = _key(result, bare)
                if "." in bare and key == bare:
                    head, tail = bare.split(".", 1)
                    holder = result.setdefault(_key(result, head), {})
                    if isinstance(holder, dict):
                        holder[_key(holder, tail)] = item
                elif op == "add" and key.lower() in multi_valued:
                    result[key] = _merge_items(result.get(key), item)
                elif isinstance(item, dict) and isinstance(result.get(key), dict):
                    result[key].update(item)
                else:
                    result[key] = item
            continue
        attribute, inner, sub = parse_path(path)
        key = _key(result, attribute)
        current = result.get(key)
        if inner is not None:
            items = current if isinstance(current, list) else []
            hits = [item for item in items if matches(inner, item)]
            if op == "remove":
                if sub is None:
                    result[key] = [item for item in items if not matches(inner, item)]
                else:
                    for item in hits:
                        if isinstance(item, dict):
                            item.pop(_key(item, sub), None)
            elif not hits:
                if op == "replace" or sub is None or inner[0] != "cmp" or inner[2] != "eq":
                    raise ScimProblem(400, "PATCH path matches nothing", "noTarget")
                fresh = {inner[1][0]: inner[3], sub: value}
                result[key] = items + [fresh]
            else:
                for item in hits:
                    if isinstance(item, dict) and sub is not None:
                        item[_key(item, sub)] = value
                    elif isinstance(item, dict) and isinstance(value, dict):
                        item.update(value)
        elif sub is not None:
            holder = current if isinstance(current, dict) else {}
            if op == "remove":
                holder.pop(_key(holder, sub), None)
            else:
                holder[_key(holder, sub)] = value
            result[key] = holder
        elif op == "remove" and isinstance(value, list) and value \
                and key.lower() in multi_valued:
            # Entra ID removes group members this way: a path plus the items to drop.
            gone = [item.get("value") if isinstance(item, dict) else item for item in value]
            result[key] = [item for item in (current if isinstance(current, list) else [])
                           if (item.get("value") if isinstance(item, dict) else item)
                           not in gone]
        elif op == "remove":
            result.pop(key, None)
        elif op == "add" and key.lower() in multi_valued:
            result[key] = _merge_items(current, value)
        else:
            result[key] = value
    return result
