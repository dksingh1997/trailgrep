"""Lookup tables shipped with Trailgrep, read from `trailgrep/lookups/builtin/`.

`manifest.json` names each table, its file, its key column and key type, and records
where the content came from and under which terms. The tables are read-only. A table
uploaded with the same name takes the built-in's place until it is deleted.

    tables = BuiltinTables()
    tables.names()                         # ["attack_tactics", "aws_denied_error_codes", ...]
    tables.info("private_ip_ranges")       # metadata, in the shape the API returns
    tables.load("private_ip_ranges")       # a loaded table with lookup() and rows()
"""

import hashlib
import json
import os
from typing import Any, Dict, List, Optional

from trailgrep.enrich.tables import table_from_file

DIRECTORY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "builtin")
MANIFEST = "manifest.json"


class BuiltinTables(object):
    """The shipped tables. Metadata is read once; rows are read when asked for."""

    def __init__(self, directory: str = DIRECTORY) -> None:
        self.directory = directory
        self._info = {}  # type: Dict[str, Dict[str, Any]]
        self._entries = {}  # type: Dict[str, Dict[str, Any]]
        path = os.path.join(directory, MANIFEST)
        try:
            with open(path, encoding="utf-8") as handle:
                manifest = json.load(handle)
        except (OSError, ValueError):
            manifest = {"tables": []}
        for entry in manifest.get("tables") or []:
            if isinstance(entry, dict) and entry.get("name") and entry.get("file"):
                self._entries[entry["name"]] = entry

    def names(self) -> List[str]:
        return sorted(self._entries)

    def __contains__(self, name: object) -> bool:
        return name in self._entries

    def path(self, name: str) -> str:
        return os.path.join(self.directory, self._entries[name]["file"])

    def info(self, name: str) -> Optional[Dict[str, Any]]:
        """Metadata of a shipped table, or None when there is none of that name."""
        entry = self._entries.get(name)
        if entry is None:
            return None
        found = self._info.get(name)
        if found is None:
            path = self.path(name)
            with open(path, "rb") as handle:
                data = handle.read()
            lines = data.decode("utf-8").splitlines()
            columns = [cell.strip() for cell in lines[0].split(",")] if lines else []
            checksum = hashlib.sha256(data).hexdigest()
            found = self._info[name] = {
                "name": name, "builtin": True, "columns": columns,
                "rows": max(0, len([line for line in lines[1:] if line.strip()])),
                "size_bytes": len(data), "key_column": entry.get("key_column") or columns[0],
                "key_type": entry.get("key_type") or "exact", "format": "csv",
                "description": entry.get("description") or "", "updated_by": "trailgrep",
                "updated_at": None, "version": 1, "content_version": "builtin-" + checksum[:16],
                "checksum": checksum, "source": entry.get("source") or "",
                "licence": entry.get("licence") or "", "can_rollback": False,
                "previous_version": None, "refresh": None,
            }
        return dict(found)

    def load(self, name: str) -> Any:
        """Read a shipped table with the table reader. Raises KeyError for an unknown name."""
        info = self.info(name)
        if info is None:
            raise KeyError(name)
        return table_from_file(self.path(name), info["key_column"], info["key_type"], kind="csv")
