"""The lookup tables rules need, and who provides them.

A rule may read a lookup table: as a set (`lookuptable("known_domains")`, in an `in`, a
join or a `let`) or to add columns (`| lookup assets ip`). A shipped rule must not depend
on something nobody provides, so every table a pack's rules read is declared in the
pack's `pack.yaml`:

    lookup_tables:
      - name: known_domains
        provided_by: pack            # created empty when the pack is installed
        key_column: domain
        columns: [domain, first_seen]
        description: Every registered domain seen in the last thirty days.
        fill: How the table gets its rows.
      - name: tor_exit_nodes
        provided_by: threat_feed     # the threat-intelligence feed of that name
      - name: private_ip_ranges
        provided_by: builtin         # shipped with Trailgrep

    table_refs(rule.parsed)          # [("known_domains", "set")]
    declared(pack_folder)            # the list above, checked
    waiting_for(rule, lookups)       # None, or why the rule cannot be evaluated yet
    ensure(lookups, tables, actor)   # create the `pack` tables that are missing, empty

**A rule waits; it does not fail.** While a table it reads does not exist, a rule is not
evaluated, and rule health says what it waits for. The same holds while a table it uses
as a set is empty: an empty allow-list would make every event look new, and an empty
indicator list can match nothing. A table that only adds columns may be empty.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Sequence, Tuple

__all__ = ["table_refs", "declared", "waiting_for", "ensure", "table_state", "PROVIDERS",
           "PackTablesError"]

PROVIDERS = ("pack", "threat_feed", "builtin")
PACK_FILE = "pack.yaml"


class PackTablesError(ValueError):
    """A `lookup_tables` entry of a pack that cannot be used."""


def table_refs(query: Any) -> List[Tuple[str, str]]:
    """The lookup tables a parsed query reads, in order of first use, each once:
    `(name, use)` with use `set` (rows are matched against) or `enrich` (columns are
    added). A table used both ways counts as `set`."""
    if query is None:
        return []
    from trailgrep.query import ast

    from .testing import walk
    found: Dict[str, str] = {}
    for node in walk(query):
        if isinstance(node, ast.LookupTable):
            found[node.name] = "set"
        elif isinstance(node, ast.Lookup):
            found.setdefault(node.table, "enrich")
    return list(found.items())


def declared(folder: str) -> List[Dict[str, Any]]:
    """The `lookup_tables` of the pack in `folder`, checked. A pack without any has
    none. Raises `PackTablesError` for an entry that cannot be used."""
    import yaml

    from trailgrep.core import yamlnumber
    path = os.path.join(folder, PACK_FILE)
    try:
        with open(path, encoding="utf-8") as handle:
            doc = yamlnumber.safe_load(handle)
    except (OSError, yaml.YAMLError) as err:
        raise PackTablesError("%s cannot be read: %s" % (path, err))
    entries = (doc or {}).get("lookup_tables") if isinstance(doc, dict) else None
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise PackTablesError("%s: lookup_tables must be a list" % path)
    out: List[Dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            raise PackTablesError("%s: every lookup table needs a name" % path)
        name = entry["name"]
        provider = entry.get("provided_by", "pack")
        if provider not in PROVIDERS:
            raise PackTablesError("%s: %s: provided_by must be one of %s"
                                  % (path, name, ", ".join(PROVIDERS)))
        columns = entry.get("columns") or []
        if not isinstance(columns, list) or not all(isinstance(item, str) for item in columns):
            raise PackTablesError("%s: %s: columns must be a list of names" % (path, name))
        key = entry.get("key_column") or (columns[0] if columns else None)
        if provider == "pack":
            if not columns or key not in columns:
                raise PackTablesError("%s: %s: a table the pack creates needs columns, and "
                                      "key_column among them" % (path, name))
            for text in ("description", "fill"):
                if not isinstance(entry.get(text), str) or not entry[text].strip():
                    raise PackTablesError("%s: %s: say in `%s` what the table holds and how "
                                          "it gets its rows" % (path, name, text))
        if any(found["name"] == name for found in out):
            raise PackTablesError("%s: %s is declared twice" % (path, name))
        out.append({"name": name, "provided_by": provider, "columns": list(columns),
                    "key_column": key, "key_type": entry.get("key_type") or "exact",
                    "description": " ".join(str(entry.get("description") or "").split()),
                    "fill": " ".join(str(entry.get("fill") or "").split())})
    return out


def table_state(lookups: Any, name: str) -> str:
    """`ok`, `empty` or `missing` for one table of a lookups mapping (the `lookups`
    service, or a plain dict of row lists as rule tests use)."""
    if lookups is None:
        return "missing"
    try:
        if name not in lookups:
            return "missing"
        table = lookups[name]
    except Exception:  # noqa: BLE001 - a table that cannot be opened is not there
        return "missing"
    count = getattr(table, "row_count", None)
    if count is None:
        try:
            count = len(table)
        except TypeError:
            rows = getattr(table, "rows", None)
            count = sum(1 for _ in rows()) if callable(rows) else 1
    return "ok" if count else "empty"


def waiting_for(rule: Any, lookups: Any,
                refs: Optional[Sequence[Tuple[str, str]]] = None) -> Optional[Dict[str, Any]]:
    """Why a rule cannot be evaluated yet because of the lookup tables it reads, or None
    when nothing stands in its way: `{"tables": [{"name", "state"}], "note": text}`.
    `refs` is `table_refs` of the rule's query, when the caller keeps it."""
    if refs is None:
        refs = table_refs(getattr(rule, "parsed", None))
    if not refs:
        return None
    blocking = []
    for name, use in refs:
        state = table_state(lookups, name)
        if state == "missing" or (state == "empty" and use == "set"):
            blocking.append({"name": name, "state": state})
    if not blocking:
        return None
    parts = ["`%s` %s" % (item["name"], "does not exist" if item["state"] == "missing"
                          else "is empty") for item in blocking]
    return {"tables": blocking,
            "note": "Not evaluated: the lookup table %s. The rule starts by itself once "
                    "the table has rows." % " and ".join(parts)}


def ensure(lookups: Any, tables: Sequence[Dict[str, Any]], actor: Any = None
           ) -> Dict[str, List[Any]]:
    """Create, empty, each `provided_by: pack` table that does not exist. A table that
    exists is left alone, whatever it holds. Returns `{"created", "existing", "waiting",
    "errors"}`: `waiting` names the tables something else provides and that are not
    there yet."""
    out: Dict[str, List[Any]] = {"created": [], "existing": [], "waiting": [], "errors": []}
    for table in tables:
        name = table["name"]
        state = table_state(lookups, name)
        if state != "missing":
            out["existing"].append(name)
            continue
        if table["provided_by"] != "pack" or lookups is None:
            out["waiting"].append(name)
            continue
        header = (",".join(table["columns"]) + "\n").encode("utf-8")
        note = table["description"]
        if table.get("fill"):
            note = (note + " To fill it: " + table["fill"]).strip()
        try:
            lookups.put(name, header, format="csv", key_column=table["key_column"],
                        key_type=table.get("key_type") or "exact", description=note[:2000],
                        actor=actor, create_only=True)
            out["created"].append(name)
        except Exception as err:  # noqa: BLE001 - the rules are installed; the table can follow
            out["errors"].append({"name": name,
                                  "error": getattr(err, "message", None) or str(err)})
    return out
