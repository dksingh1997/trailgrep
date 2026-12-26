"""The part of JSON Schema 2020-12 the tool schemas use, and a validator for it.

    problems = validate({"query": 5}, schema)     # ["query: must be a string, not a number"]
    check_schema(schema)                          # raises ValueError for a keyword not handled

Supported keywords: `type` (one name or a list), `properties`, `required`,
`additionalProperties` (true, false or a schema), `items`, `enum`, `const`, `minimum`,
`maximum`, `minLength`, `maxLength`, `minItems`, `maxItems`, `pattern`, `anyOf`. The
annotation keywords `title`, `description`, `default`, `examples` and `$schema` are
accepted and ignored. Nothing else may appear in a tool schema: `check_schema` refuses
it, so a schema never promises a check the validator does not make. There is no `$ref`,
so no schema can point anywhere.

Messages are written for the agent that sent the arguments: each names the argument and
says what to send instead.
"""

import re
from typing import Any, Dict, List

__all__ = ["validate", "check_schema", "DIALECT", "MAX_DEPTH"]

DIALECT = "https://json-schema.org/draft/2020-12/schema"
MAX_DEPTH = 12

_CHECKED = frozenset(("type", "properties", "required", "additionalProperties", "items",
                      "enum", "const", "minimum", "maximum", "minLength", "maxLength",
                      "minItems", "maxItems", "pattern", "anyOf"))
_ANNOTATIONS = frozenset(("title", "description", "default", "examples", "$schema"))
_TYPES = ("object", "array", "string", "integer", "number", "boolean", "null")
_NAMES = {"object": "an object", "array": "a list", "string": "a string",
          "integer": "a whole number", "number": "a number", "boolean": "true or false",
          "null": "null"}


def _kind(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "integer" if value == int(value) and abs(value) < 2 ** 53 else "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, (list, tuple)):
        return "array"
    return "unknown"


def _is(value: Any, name: str) -> bool:
    kind = _kind(value)
    if name == "number":
        return kind in ("integer", "number")
    return kind == name


def _shown(value: Any) -> str:
    return _NAMES.get(_kind(value), "that value")


def check_schema(schema: Any, depth: int = 0) -> None:
    """Raise ValueError when a schema uses something this module does not validate."""
    if depth > MAX_DEPTH:
        raise ValueError("schema is nested deeper than %d levels" % MAX_DEPTH)
    if not isinstance(schema, dict):
        raise ValueError("a schema is an object, not %s" % _shown(schema))
    for key in schema:
        if key not in _CHECKED and key not in _ANNOTATIONS:
            raise ValueError("schema keyword %r is not supported" % (key,))
    declared = schema.get("$schema")
    if declared is not None and declared != DIALECT:
        raise ValueError("schema dialect %r is not supported; use %s" % (declared, DIALECT))
    kinds = schema.get("type")
    if kinds is not None:
        names = kinds if isinstance(kinds, list) else [kinds]
        for name in names:
            if name not in _TYPES:
                raise ValueError("schema type %r is not a JSON type" % (name,))
    properties = schema.get("properties")
    if properties is not None:
        if not isinstance(properties, dict):
            raise ValueError("`properties` is an object of schemas")
        for name, sub in properties.items():
            check_schema(sub, depth + 1)
    required = schema.get("required")
    if required is not None:
        if not isinstance(required, list) or not all(isinstance(n, str) for n in required):
            raise ValueError("`required` is a list of names")
        for name in required:
            if properties is None or name not in properties:
                raise ValueError("required name %r has no schema in `properties`" % (name,))
    extra = schema.get("additionalProperties")
    if isinstance(extra, dict):
        check_schema(extra, depth + 1)
    elif extra is not None and not isinstance(extra, bool):
        raise ValueError("`additionalProperties` is true, false or a schema")
    if "items" in schema:
        check_schema(schema["items"], depth + 1)
    if "anyOf" in schema:
        options = schema["anyOf"]
        if not isinstance(options, list) or not options:
            raise ValueError("`anyOf` is a non-empty list of schemas")
        for sub in options:
            check_schema(sub, depth + 1)
    if "enum" in schema and (not isinstance(schema["enum"], list) or not schema["enum"]):
        raise ValueError("`enum` is a non-empty list")
    if "pattern" in schema:
        try:
            re.compile(schema["pattern"])
        except (re.error, TypeError) as err:
            raise ValueError("`pattern` is not a regular expression: %s" % (err,))
    for key in ("minimum", "maximum"):
        if key in schema and not _is(schema[key], "number"):
            raise ValueError("`%s` is a number" % key)
    for key in ("minLength", "maxLength", "minItems", "maxItems"):
        if key in schema and (not _is(schema[key], "integer") or schema[key] < 0):
            raise ValueError("`%s` is a whole number, 0 or more" % key)


def _at(path: str, name: Any) -> str:
    if isinstance(name, int):
        return "%s[%d]" % (path, name)
    return "%s.%s" % (path, name) if path else str(name)


def _label(path: str) -> str:
    return path or "arguments"


def _validate(value: Any, schema: Dict[str, Any], path: str, problems: List[str],
              depth: int) -> None:
    if depth > MAX_DEPTH or len(problems) >= 8:
        return
    kinds = schema.get("type")
    if kinds is not None:
        names = kinds if isinstance(kinds, list) else [kinds]
        if not any(_is(value, name) for name in names):
            wanted = " or ".join(_NAMES[name] for name in names)
            problems.append("%s: must be %s, not %s" % (_label(path), wanted, _shown(value)))
            return
    if "const" in schema and value != schema["const"]:
        problems.append("%s: must be %r" % (_label(path), schema["const"]))
    if "enum" in schema and value not in schema["enum"]:
        problems.append("%s: must be one of %s" % (
            _label(path), ", ".join(str(item) for item in schema["enum"])))
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            problems.append("%s: must not be empty" % _label(path) if schema["minLength"] == 1
                            else "%s: must be at least %d characters"
                            % (_label(path), schema["minLength"]))
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            problems.append("%s: must be at most %d characters"
                            % (_label(path), schema["maxLength"]))
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            problems.append("%s: does not have the expected form (%s)"
                            % (_label(path), schema.get("description") or schema["pattern"]))
    if _is(value, "number") and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            problems.append("%s: must be %s or more" % (_label(path), schema["minimum"]))
        if "maximum" in schema and value > schema["maximum"]:
            problems.append("%s: must be %s or less" % (_label(path), schema["maximum"]))
    if isinstance(value, (list, tuple)):
        if "minItems" in schema and len(value) < schema["minItems"]:
            problems.append("%s: needs at least %d item(s)" % (_label(path), schema["minItems"]))
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            problems.append("%s: takes at most %d items" % (_label(path), schema["maxItems"]))
        items = schema.get("items")
        if isinstance(items, dict):
            for index, item in enumerate(value):
                _validate(item, items, _at(path, index), problems, depth + 1)
    if isinstance(value, dict):
        properties = schema.get("properties") or {}
        for name in schema.get("required") or ():
            if name not in value:
                problems.append("%s: is required" % _at(path, name))
        extra = schema.get("additionalProperties")
        for name, item in value.items():
            if name in properties:
                _validate(item, properties[name], _at(path, name), problems, depth + 1)
            elif extra is False:
                known = ", ".join(sorted(properties)) or "none"
                problems.append("%s: is not an argument of this tool (arguments: %s)"
                                % (_at(path, name), known))
            elif isinstance(extra, dict):
                _validate(item, extra, _at(path, name), problems, depth + 1)
    options = schema.get("anyOf")
    if options:
        for option in options:
            found = []  # type: List[str]
            _validate(value, option, path, found, depth + 1)
            if not found:
                break
        else:
            problems.append("%s: does not match any of the allowed forms" % _label(path))


def validate(value: Any, schema: Dict[str, Any]) -> List[str]:
    """The problems of `value` under `schema`; an empty list means it is valid."""
    problems = []  # type: List[str]
    _validate(value, schema, "", problems, 0)
    return problems
