"""Who refers to a lookup table: detection rules and ingest-time enrichment steps.

A rule refers to a table when its query names it in `lookup <table> ...`,
`lookuptable("<table>")`, `in lookuptable(...)` or `join lookuptable(...)`, at any depth of
subquery. An enrichment step refers to a table through its `table` or `tables` option; the
steps live in index rules, collect rules and connections.
"""

import dataclasses
import re
from typing import Any, Dict, Iterator, List, Set

from trailgrep.query import ast

STEP_KINDS = ("index_rules", "collect_rules", "connections")


def tables_in_query(node: Any) -> Set[str]:
    """Names of the lookup tables a parsed query reads."""
    found = set()  # type: Set[str]
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, ast.Lookup):
            if isinstance(item.table, str):
                found.add(item.table)
        elif isinstance(item, ast.LookupTable):
            found.add(item.name)
        if isinstance(item, (list, tuple)):
            stack.extend(item)
        elif dataclasses.is_dataclass(item) and not isinstance(item, type):
            stack.extend(getattr(item, field.name) for field in dataclasses.fields(item))
    return found


def _mentions_in_text(text: str, name: str) -> bool:
    quoted = re.escape(name)
    pattern = (r"\blookup\s*\(?\s*[\"']?%s[\"']?(?![A-Za-z0-9_-])"
               r"|lookuptable(?:\.read)?\s*\(\s*[\"']%s[\"']" % (quoted, quoted))
    return re.search(pattern, text, re.IGNORECASE) is not None


def query_mentions(query: Any, name: str) -> bool:
    """True when the query text reads the table. A query that does not parse is checked
    as text, so a broken rule still protects the table it names."""
    if not isinstance(query, str) or name not in query:
        return False
    try:
        from trailgrep.query import parse
        return name in tables_in_query(parse(query))
    except Exception:  # noqa: BLE001 - QueryError, or a parser that is not installed
        return _mentions_in_text(query, name)


def _steps(value: Any, depth: int = 0) -> Iterator[Dict[str, Any]]:
    """Every object below `value` that looks like a transform step (it has a `type`)."""
    if depth > 8:
        return
    if isinstance(value, dict):
        if isinstance(value.get("type"), str):
            yield value
        for item in value.values():
            if isinstance(item, (dict, list)):
                for step in _steps(item, depth + 1):
                    yield step
    elif isinstance(value, list):
        for item in value:
            for step in _steps(item, depth + 1):
                yield step


def steps_mention(body: Any, name: str) -> bool:
    """True when a transform step in a record names the table."""
    for step in _steps(body):
        if step.get("table") == name:
            return True
        tables = step.get("tables")
        if isinstance(tables, list) and name in tables:
            return True
    return False


def references(store: Any, name: str) -> List[Dict[str, Any]]:
    """Everything in the store that refers to the table: `{"kind", "id", "name"}` each."""
    found = []  # type: List[Dict[str, Any]]
    for record in store.list_all("rules"):
        if query_mentions(record.body.get("query"), name):
            found.append({"kind": "rule", "id": record.id, "name": record.body.get("name")})
    for kind in STEP_KINDS:
        for record in store.list_all(kind):
            if steps_mention(record.body, name):
                found.append({"kind": kind[:-1], "id": record.id,
                              "name": record.body.get("name")})
    return found
