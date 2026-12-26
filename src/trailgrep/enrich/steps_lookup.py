"""The `lookup` step, and the context a step is compiled in.

`lookup` reads a key from the event, finds the row for it in a lookup table and copies
the row's columns into the event:

    {"type": "lookup", "table": "assets", "field": "client.ip", "match": "cidr",
     "target": "asset"}

The table is named by `table` (a table in the lookup table store, which follows
replacements while ingest runs) or by `path` (a CSV, JSON lines or MMDB file read once,
for a local config file).
"""

from __future__ import annotations

import os
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import fields as opt
from .fields import Event, TransformError, get_path, merge_into, set_path
from .mmdb import flatten_record
from .tables import (KEY_TYPES, LookupTableError, LookupTableStore, MmdbTable, RowTable, Table,
                     default_store, table_from_file)

Step = Callable[[Event, Dict[str, Any]], Any]
_MISSING = object()


class StepContext(object):
    """What `compile_steps` was given, for the builders that need it.

    source: the rule's source type (for `normalize`).
    tables: a `LookupTableStore`, a directory, or None for the default store.
    allow_python: whether `python` steps may be compiled.
    allow_files: whether a step may name a file with `path`. Turn it off for steps that
        did not come from a trusted local file.
    """

    def __init__(self, source: Any = None, tables: Any = None, allow_python: bool = False,
                 allow_files: bool = True) -> None:
        self.source = source
        self.allow_python = allow_python
        self.allow_files = allow_files
        self._tables = tables

    def store(self) -> LookupTableStore:
        if self._tables is None:
            self._tables = default_store()
        elif isinstance(self._tables, (str, os.PathLike)):
            self._tables = LookupTableStore(self._tables)
        return self._tables

    def table(self, spec: Dict[str, Any], key_column: Optional[str] = None,
              key_type: str = "exact") -> Callable[[], Table]:
        """Resolve a step's `table` or `path` option to `get() -> Table`."""
        name, path = spec.get("table"), spec.get("path")
        if (name is None) == (path is None):
            raise TransformError("give 'table' (a lookup table name) or 'path' (a file), "
                                 "one of the two")
        if name is not None:
            if not isinstance(name, str) or not name:
                raise TransformError("'table' must be a lookup table name, not %r" % (name,))
            try:
                return self.store().handle(name).table
            except LookupTableError as err:
                raise TransformError("'table': %s (tables are read from %s)"
                                     % (err, self.store().root))
        if not isinstance(path, str) or not path:
            raise TransformError("'path' must be a file name, not %r" % (path,))
        if not self.allow_files:
            raise TransformError("'path': reading a file by path is not allowed here; "
                                 "upload it as a lookup table and name it with 'table'")
        try:
            loaded = table_from_file(path, key_column, key_type)
        except LookupTableError as err:
            raise TransformError("'path': %s" % (err,))
        return lambda: loaded


def _key_values(value: Any) -> List[Any]:
    """The keys to try for a field value: the value, or each element of a list."""
    if value is None or type(value) is dict:
        return []
    if type(value) is list:
        return [item for item in value if item is not None and type(item) not in (dict, list)]
    return [value]


def build_lookup(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("table", "path", "field", "column", "match", "target", "output",
                             "overwrite"))
    field = opt.source_path(spec, "field")
    column = None if spec.get("column") is None else opt.text(spec, "column")
    match = None
    if spec.get("match") is not None:
        match = opt.choice(spec, "match", KEY_TYPES, "exact")
    target = opt.optional_target(spec, "target")
    overwrite = opt.boolean(spec, "overwrite", False)
    getter = context.table(spec, column, match or "exact")
    # `output` picks columns: a list keeps their names under `target`, a mapping sends
    # each column to a field of its own.
    output = spec.get("output")
    wanted: Optional[List[str]] = None
    mapped: Optional[List[Tuple[str, Tuple[str, ...]]]] = None
    if isinstance(output, dict) and output:
        mapped = []
        for name, where in output.items():
            if not isinstance(name, str) or not name:
                raise TransformError("'output' must map column names to field names")
            mapped.append((name, opt.target_path({"output": where}, "output")))
    elif output is not None:
        wanted = opt.text_list(spec, "output")
    if mapped is None and target is None:
        raise TransformError("give 'target' (where the row goes), or 'output' as a mapping "
                             "from columns to fields")
    table = getter()
    if isinstance(table, RowTable):
        try:
            table.index(column, match)  # builds the index now and checks the column
        except LookupTableError as err:
            raise TransformError("%s" % (err,))
        known = set(table.info.columns)
        for name in (wanted or []) + [name for name, _ in (mapped or [])]:
            if name not in known:
                raise TransformError("'output': the table has no column %r (it has: %s)"
                                     % (name, ", ".join(table.info.columns)))

    def find(table: Table, key: Any) -> Optional[Tuple[Dict[str, Any], Optional[str]]]:
        """The matching row and the name of its key column."""
        if isinstance(table, MmdbTable):
            found = table.record(key if type(key) is str else str(key))
            if found is None:
                return None
            record = found[0] if type(found[0]) is dict else {"value": found[0]}
            return record, None
        if isinstance(table, RowTable):
            row = table.index(column, match).find(key)
            if row is None:
                return None
            return row, column or table.info.key_column
        row = table.lookup(key)
        return None if row is None else (row, None)

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        keys = _key_values(get_path(event, field))
        if not keys:
            return event
        try:
            table = getter()
            found = None
            for key in keys:
                found = find(table, key)
                if found is not None:
                    break
        except (LookupTableError, OSError):
            return event  # the table was replaced by one this step cannot use
        if found is None:
            return event
        row, key_column = found
        if mapped is not None or wanted is not None:
            flat = row if isinstance(table, RowTable) else flatten_record(row, as_text=False)
        if mapped is not None:
            for name, where in mapped:
                value = flat.get(name)
                if value is not None and (overwrite or get_path(event, where) is None):
                    set_path(event, where, value)
            return event
        if wanted is not None:
            values = {name: flat[name] for name in wanted if flat.get(name) is not None}
        elif isinstance(table, RowTable):
            values = {name: value for name, value in row.items() if name != key_column}
        else:
            values = opt.clone(row)
        if values:
            merge_into(event, target, values, overwrite)  # type: ignore[arg-type]
        return event

    return step


BUILDERS = {"lookup": build_lookup}
