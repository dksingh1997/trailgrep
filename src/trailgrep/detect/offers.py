"""Which rule packs have rules for a source type, and the call that turns them on.

Connecting a source should end with "57 rules are available for this source: turn them
on". This is the data for that sentence, for whoever shows a connection:

    from trailgrep.detect.offers import pack_offers          # import where it is called
    offers = pack_offers(app.store, ["k8s:audit"], app.config.get("rules_dir"))

    [{"pack_id": "kubernetes", "name": "Kubernetes", "version": "1",
      "source_types": ["k8s:audit"],
      "rules_available": 57,       # rules of the pack written for these source types
      "rules_total": 57,           # rules in the pack
      "rules_installed": 0, "rules_active": 0, "rules_staging": 0, "rules_paused": 0,
      "state": "not_installed",    # not_installed, staging, partly_active, active
      "update_available": False,   # an install would change something (by rule content)
      "lookup_tables": [],         # tables the pack's rules read: name, provided_by
      "href": "/detections?pack=kubernetes",
      "api": "/v1/rule-packs/kubernetes",
      "turn_on": {"method": "POST", "path": "/v1/rule-packs/kubernetes/install",
                  "body": {"status": "active", "activate": True},
                  "needs": ["rules:write", "rules:promote"]},
      "try_first": {"method": "POST", "path": "/v1/rule-packs/kubernetes/install",
                    "body": {"status": "staging"}, "needs": ["rules:write"]}}]

`turn_on` is one call whatever the state: it installs what is missing as active and
makes the rules that are already installed active too. `try_first` installs the pack in
staging, where rules record what they would raise and send nothing. Packs come with the
most rules for the source first; a pack with no rule for it is left out.

A rule counts for a source type when it names the type in `data_sources` or as `_type`
in its query, so the counts here can add up to more than a count of queries that name
the type: the rules of the cross-source pack are written on `ecs.*` fields for many
sources. The packs on disk are read once and looked at again every `KEEP_SECONDS`.

Nothing here imports the connections package, and this module is imported nowhere at
import time, so it can be called from there without a cycle.
"""

from __future__ import annotations

import fnmatch
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

__all__ = ["pack_offers", "rule_types", "KEEP_SECONDS"]

#: How long the packs read from disk are used before they are looked at again.
KEEP_SECONDS = 30.0

_LOCK = threading.Lock()
#: rules folder -> (when read, [(pack, {rule id: source types}, lookup tables)])
_SHELF: Dict[str, Tuple[float, List[Tuple[Dict[str, Any], Dict[str, Tuple[str, ...]],
                                          List[Dict[str, Any]]]]]] = {}
#: pack path -> (the loaded pack it was computed from, {rule id: source types})
_TYPES: Dict[str, Tuple[Any, Dict[str, Tuple[str, ...]]]] = {}


def rule_types(pack: Dict[str, Any]) -> Dict[str, Tuple[str, ...]]:
    """The source types each rule of a loaded pack is written for (`Rule.source_types`).
    Kept until the pack on disk changes."""
    from .rules import validate_rule
    key = pack.get("path") or pack["id"]
    cached = _TYPES.get(key)
    if cached is not None and cached[0] is pack:
        return cached[1]
    found: Dict[str, Tuple[str, ...]] = {}
    for doc in pack.get("rules") or []:
        try:
            found[doc["id"]] = tuple(kind.lower() for kind in validate_rule(doc).source_types)
        except Exception:  # noqa: BLE001 - a rule that does not load is for no source
            found[doc["id"]] = ()
    _TYPES[key] = (pack, found)
    return found


def _shelf(root: Optional[str], refresh: bool = False):
    """Every shipped pack with the source types of its rules and its lookup tables."""
    from trailgrep.rulepacks import packs

    from . import packtables
    key = str(root or "")
    with _LOCK:
        kept = _SHELF.get(key)
        if kept is not None and not refresh and time.monotonic() - kept[0] < KEEP_SECONDS:
            return kept[1]
    shelf = []
    for meta in packs.list_packs(root):
        try:
            pack = packs.load_pack(meta["id"], root)
        except packs.PackError:
            continue
        try:
            tables = [{"name": table["name"], "provided_by": table["provided_by"]}
                      for table in packtables.declared(pack["path"])]
        except packtables.PackTablesError:
            tables = []
        shelf.append((pack, rule_types(pack), tables))
    with _LOCK:
        _SHELF[key] = (time.monotonic(), shelf)
    return shelf


def _for(kinds: Iterable[str], wanted: List[str]) -> List[str]:
    """The wanted source types a rule is written for. A rule may name a pattern."""
    kinds = list(kinds)
    return [name for name in wanted
            if name in kinds or any("*" in kind and kind != "*" and fnmatch.fnmatchcase(name, kind)
                                    for kind in kinds)]


def pack_offers(store: Any, source_types: Iterable[str], root: Optional[str] = None,
                refresh: bool = False) -> List[Dict[str, Any]]:
    """See the module text. `store` is the metadata store; `source_types` the `_type`
    values of the connection (one, usually); `root` the rules folder (`rules_dir`);
    `refresh` reads the packs from disk now."""
    from trailgrep.rulepacks import packs as rulepacks
    wanted = sorted({str(name).lower() for name in source_types if name})
    if not wanted:
        return []
    stored: Optional[Dict[str, Dict[str, Any]]] = None
    installed_packs: Optional[Dict[str, Dict[str, Any]]] = None
    offers: List[Dict[str, Any]] = []
    for pack, types, tables in _shelf(root, refresh):
        mine = {rule_id: _for(kinds, wanted) for rule_id, kinds in types.items()}
        mine = {rule_id: found for rule_id, found in mine.items() if found}
        if not mine:
            continue
        if stored is None:
            stored = {record.id: record.body for record in store.list_all("rules")}
            installed_packs = {record.id: record.body
                               for record in store.list_all("rule_packs")}
        counts = {"active": 0, "staging": 0, "paused": 0}
        for rule_id in mine:
            body = stored.get(rule_id)
            if body is not None and body.get("pack") == pack["id"]:
                status = body.get("status") or "active"
                counts[status] = counts.get(status, 0) + 1
        installed = sum(counts.values())
        state = "not_installed" if not installed else (
            "active" if counts["active"] == len(mine) else
            "partly_active" if counts["active"] else "staging")
        record = (installed_packs or {}).get(pack["id"])
        path = "/v1/rule-packs/%s" % pack["id"]
        offers.append({
            "pack_id": pack["id"], "name": pack["name"], "description": pack["description"],
            "version": pack["version"],
            "source_types": sorted({name for found in mine.values() for name in found}),
            "rules_available": len(mine), "rules_total": pack["rule_count"],
            "rules_installed": installed, "rules_active": counts["active"],
            "rules_staging": counts["staging"], "rules_paused": counts["paused"],
            "state": state,
            # The same answer as `update_available` of the pack itself: by the content
            # of the rules, so a pack that changed under one version number says so.
            "update_available": rulepacks.update_available(pack, record, stored),
            "lookup_tables": [dict(table) for table in tables],
            "href": "/detections?pack=%s" % pack["id"], "api": path,
            "turn_on": {"method": "POST", "path": path + "/install",
                        "body": {"status": "active", "activate": True},
                        "needs": ["rules:write", "rules:promote"]},
            "try_first": {"method": "POST", "path": path + "/install",
                          "body": {"status": "staging"}, "needs": ["rules:write"]},
        })
    offers.sort(key=lambda offer: (-offer["rules_available"], offer["pack_id"]))
    return offers
