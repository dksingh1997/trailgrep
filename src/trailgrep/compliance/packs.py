"""Compliance packs: YAML files that say which evidence supports which control.

    packs = load_packs()                  # {"soc2": {...}, "iso27001": {...}, ...}
    broken = invalid_packs()              # [{"id", "file", "status": "invalid", "reason"}]
    pack = get_pack("pci-dss")            # raises UnknownPack, or PackError when broken

A pack is one file, `rules/compliance/pack.<id>.yaml`:

    id: soc2
    title: SOC 2, common criteria CC6 and CC7
    framework: SOC 2
    version: "2017"
    summary: What the pack covers and what it leaves out.
    controls:
      - id: CC6.1
        title: Logical access to systems is restricted
        description: The control in plain words (ours, not the standard's).
        rule_tags: [attack.initial-access, "attack.t1078*"]     # optional, globs allowed
        rule_ids: ["aws.signin.*"]                              # optional, globs allowed
        evidence:
          - use: admin-console-signins          # an item of `_evidence.yaml`
          - id: my-item                         # or an item written here
            title: Something specific
            type: query                         # or `platform` with `source: retention`
            query: ecs.event.action=ConsoleLogin | stats count() by ecs.user.name
            sources: [aws:cloudtrail]           # optional: the source types it reads

`_evidence.yaml` in the same folder holds the items packs share. The file names keep
these files out of the detection rule loaders, which skip `_*` and `pack.*`.

Every pack is checked when it is loaded: a query must parse and must end in a table (a
`stats`, `fields` or similar stage), a platform source must be one this version collects,
`sources` must name source types this version knows, and a control that asks for rule
coverage must say which tags or ids count.

One file that is wrong does not take the others with it. It is left out of
`load_packs`, listed by `invalid_packs` with the reason, and `get_pack` raises
`PackError` for it. A shared item that is wrong breaks only the packs that use it.
"""

import fnmatch
import os
import re
import threading
from typing import Any, Dict, List, Mapping, Optional, Tuple

import yaml

from trailgrep.core import yamlnumber
from trailgrep.query import QueryError, parse

__all__ = ["PackError", "UnknownPack", "PLATFORM_SOURCES", "default_dir", "load_packs",
           "invalid_packs", "invalid_brief", "get_pack", "pack_ids", "brief", "view",
           "load_pack_text", "matches"]

#: Platform evidence this version collects, with the permission the reader needs.
PLATFORM_SOURCES = {
    "retention": "indexes:read",
    "roles": "users:read",
    "role_definitions": "users:read",
    "rule_changes": "audit:read",
    "access_changes": "audit:read",
    "rule_coverage": "rules:read",
    "source_health": "alerts:read",
    "alert_handling": "alerts:read",
    "cases": "cases:read",
}
LIBRARY_FILE = "_evidence.yaml"
MAX_LIMIT = 1000
DEFAULT_LIMIT = 200
_PACK_FILE = re.compile(r"^pack\.([a-z0-9][a-z0-9\-]{0,39})\.ya?ml$")
_ITEM_ID = re.compile(r"^[a-z0-9][a-z0-9\-]{0,63}$")
_CONTROL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()\-]{0,39}$")
_lock = threading.Lock()
_cache = {}  # type: Dict[str, Tuple[Any, Dict[str, Dict[str, Any]], List[Dict[str, Any]]]]
#: The key under which a shared items file that cannot be read at all is remembered.
_WHOLE_FILE = "*"


class PackError(ValueError):
    """A pack file is wrong. The message names the file and the place in it."""

    code = "invalid_pack"
    #: The pack exists and cannot be used as it is: the request is fine, the file is not.
    status = 409

    def to_dict(self) -> Dict[str, Any]:
        # Shown to the caller: it names a file and a key of a pack, nothing private, and
        # without it the person who can fix the file only sees "something went wrong".
        return {"error": {"code": self.code, "message": str(self)}}


class UnknownPack(LookupError):
    """There is no pack with this id."""

    code = "not_found"
    status = 404

    def __init__(self, pack_id: Any, known: List[str]):
        self.message = "There is no compliance pack named %s. The packs are: %s." % (
            pack_id, ", ".join(known) or "none")
        LookupError.__init__(self, self.message)

    def to_dict(self) -> Dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}


def default_dir() -> str:
    """`TRAILGREP_COMPLIANCE_DIR`, else `compliance/` inside the rules folder
    (`TRAILGREP_RULES_DIR`, or `rules/` next to `src/` in a checkout)."""
    configured = os.environ.get("TRAILGREP_COMPLIANCE_DIR")
    if configured:
        return configured
    rules = os.environ.get("TRAILGREP_RULES_DIR")
    if not rules:
        from trailgrep.core.resources import shipped_dir
        rules = shipped_dir("rules")  # the checkout's folder, else the copy inside a wheel
    if not rules:
        here = os.path.dirname(os.path.abspath(__file__))
        rules = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(here))), "rules")
    return os.path.join(rules, "compliance")


def matches(value: Any, patterns: Any) -> List[str]:
    """The patterns (exact text or `*` globs, compared without case) that `value`
    matches."""
    text = str(value).lower()
    return [pattern for pattern in patterns or []
            if fnmatch.fnmatchcase(text, str(pattern).lower())]


def _text(value: Any, where: str, required: bool = True, limit: int = 2000) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or not value.strip():
        raise PackError("%s must be text." % where)
    cleaned = " ".join(value.split())
    if len(cleaned) > limit:
        raise PackError("%s is longer than %d characters." % (where, limit))
    return cleaned


def _strings(value: Any, where: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip()
                                              for item in value):
        raise PackError("%s must be a list of texts." % where)
    return [item.strip() for item in value]


def _item(raw: Any, where: str, name: Optional[str] = None) -> Dict[str, Any]:
    """One evidence item, checked."""
    if not isinstance(raw, Mapping):
        raise PackError("%s must be an object." % where)
    unknown = sorted(set(raw) - {"id", "title", "type", "query", "source", "sources", "why",
                                 "limit"})
    if unknown:
        raise PackError("%s has an unknown key: %s." % (where, unknown[0]))
    ident = name if name is not None else raw.get("id")
    if not isinstance(ident, str) or not _ITEM_ID.match(ident):
        raise PackError("%s needs an id of lower-case letters, digits and hyphens." % where)
    out = {"id": ident, "title": _text(raw.get("title"), "%s.title" % where, limit=200),
           "type": raw.get("type"), "why": _text(raw.get("why"), "%s.why" % where, False)}
    if out["type"] == "query":
        if not isinstance(raw.get("query"), str) or not raw["query"].strip():
            raise PackError("%s is a query item and needs `query`." % where)
        text = "\n".join(line.rstrip() for line in raw["query"].strip().splitlines())
        try:
            parsed = parse(text)
        except QueryError as err:
            raise PackError("%s.query does not parse: %s" % (where, err.message))
        if not parsed.stages:
            raise PackError("%s.query must end in a table: add `| stats ...` or "
                            "`| fields ...`, so the evidence has named columns." % where)
        limit = raw.get("limit", DEFAULT_LIMIT)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
            raise PackError("%s.limit must be a whole number from 1 to %d." % (where, MAX_LIMIT))
        out.update({"query": text, "source": None, "limit": limit,
                    "sources": _source_types(raw.get("sources"), "%s.sources" % where)})
    elif out["type"] == "platform":
        if raw.get("source") not in PLATFORM_SOURCES:
            raise PackError("%s.source must be one of: %s." % (
                where, ", ".join(sorted(PLATFORM_SOURCES))))
        if raw.get("sources") is not None:
            raise PackError("%s.sources applies to query items only; a platform item "
                            "reads Trailgrep itself." % where)
        out.update({"query": None, "source": raw["source"], "limit": MAX_LIMIT,
                    "sources": []})
    else:
        raise PackError("%s.type must be query or platform." % where)
    return out


def _source_types(value: Any, where: str) -> List[str]:
    """The source types a query item reads, for example `aws:cloudtrail`. They decide
    what an empty result is put down to: no events, or no logs at all."""
    names = _strings(value, where)
    if not names:
        return []
    from trailgrep.sources import get_source
    out = []  # type: List[str]
    for name in names:
        if get_source(name) is None:
            raise PackError("%s names %s, which is not a source type of this version. "
                            "Source types look like aws:cloudtrail or okta:system." % (where,
                                                                                    name))
        if name not in out:
            out.append(name)
    return out


def _library(folder: str) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, str]]:
    """(the shared items that are right, the reason for each one that is wrong). A file
    that cannot be read at all is one reason under `_WHOLE_FILE`."""
    path = os.path.join(folder, LIBRARY_FILE)
    if not os.path.isfile(path):
        return {}, {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = yamlnumber.safe_load(handle)
    except (OSError, UnicodeError, yaml.YAMLError) as err:
        return {}, {_WHOLE_FILE: "%s cannot be read: %s" % (LIBRARY_FILE,
                                                            " ".join(str(err).split()))}
    items = data.get("items") if isinstance(data, Mapping) else None
    if not isinstance(items, Mapping):
        return {}, {_WHOLE_FILE: "%s must hold `items`, an object of name to evidence item."
                                 % LIBRARY_FILE}
    good, wrong = {}, {}  # type: Dict[str, Dict[str, Any]], Dict[str, str]
    for name, raw in items.items():
        try:
            good[str(name)] = _item(raw, "%s: items.%s" % (LIBRARY_FILE, name), str(name))
        except PackError as err:
            wrong[str(name)] = str(err)
    return good, wrong


def _control(raw: Any, where: str, library: Mapping[str, Dict[str, Any]],
             wrong: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise PackError("%s must be an object." % where)
    unknown = sorted(set(raw) - {"id", "title", "description", "rule_tags", "rule_ids",
                                 "evidence"})
    if unknown:
        raise PackError("%s has an unknown key: %s." % (where, unknown[0]))
    ident = raw.get("id")
    if isinstance(ident, (int, float)) and not isinstance(ident, bool):
        ident = str(ident)
    if not isinstance(ident, str) or not _CONTROL_ID.match(ident):
        raise PackError("%s needs an id such as CC6.1 or 10.2.1.4 (write numbers in "
                        "quotes)." % where)
    where = "%s (%s)" % (where, ident)
    out = {"id": ident, "title": _text(raw.get("title"), "%s.title" % where, limit=200),
           "description": _text(raw.get("description"), "%s.description" % where),
           "rule_tags": _strings(raw.get("rule_tags"), "%s.rule_tags" % where),
           "rule_ids": _strings(raw.get("rule_ids"), "%s.rule_ids" % where),
           "evidence": []}  # type: Dict[str, Any]
    listed = raw.get("evidence")
    if not isinstance(listed, list) or not listed:
        raise PackError("%s needs at least one evidence item." % where)
    seen = set()
    for number, entry in enumerate(listed):
        place = "%s.evidence.%d" % (where, number)
        if isinstance(entry, Mapping) and "use" in entry:
            if set(entry) - {"use", "title", "why"}:
                raise PackError("%s: with `use`, only `title` and `why` may be set." % place)
            if entry["use"] not in library:
                reason = (wrong or {}).get(entry["use"]) or (wrong or {}).get(_WHOLE_FILE)
                if reason:
                    raise PackError("%s uses the shared item %s, which is wrong: %s"
                                    % (place, entry["use"], reason))
                raise PackError("%s uses %s, which is not in %s." % (place, entry["use"],
                                                                    LIBRARY_FILE))
            item = dict(library[entry["use"]])
            if entry.get("title") is not None:
                item["title"] = _text(entry["title"], "%s.title" % place, limit=200)
            if entry.get("why") is not None:
                item["why"] = _text(entry["why"], "%s.why" % place)
        else:
            item = _item(entry, place)
        if item["id"] in seen:
            raise PackError("%s repeats the evidence item %s." % (place, item["id"]))
        seen.add(item["id"])
        if item["source"] == "rule_coverage" and not (out["rule_tags"] or out["rule_ids"]):
            raise PackError("%s asks for rule coverage, so the control needs `rule_tags` "
                            "or `rule_ids`." % place)
        out["evidence"].append(item)
    return out


def load_pack_text(text: str, library: Optional[Mapping[str, Dict[str, Any]]] = None,
                   name: str = "pack",
                   wrong: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Check one pack given as YAML text and return it. `wrong` holds the reason for
    every shared item that could not be read, so a pack that uses one says why."""
    try:
        data = yamlnumber.safe_load(text)
    except yaml.YAMLError as err:
        raise PackError("%s is not valid YAML: %s" % (name, " ".join(str(err).split())))
    if not isinstance(data, Mapping):
        raise PackError("%s must be a YAML object." % name)
    unknown = sorted(set(data) - {"id", "title", "framework", "version", "summary", "controls"})
    if unknown:
        raise PackError("%s has an unknown key: %s." % (name, unknown[0]))
    ident = data.get("id")
    if not isinstance(ident, str) or not re.match(r"^[a-z0-9][a-z0-9\-]{0,39}$", ident):
        raise PackError("%s needs an id of lower-case letters, digits and hyphens." % name)
    version = data.get("version")
    if isinstance(version, (int, float)) and not isinstance(version, bool):
        version = str(version)
    pack = {"id": ident, "title": _text(data.get("title"), "%s: title" % name, limit=200),
            "framework": _text(data.get("framework"), "%s: framework" % name, limit=200),
            "version": _text(version, "%s: version" % name, limit=80),
            "summary": _text(data.get("summary"), "%s: summary" % name),
            "controls": []}  # type: Dict[str, Any]
    controls = data.get("controls")
    if not isinstance(controls, list) or not controls:
        raise PackError("%s needs at least one control." % name)
    seen = set()
    for number, raw in enumerate(controls):
        control = _control(raw, "%s: controls.%d" % (name, number), library or {}, wrong)
        if control["id"] in seen:
            raise PackError("%s repeats the control %s." % (name, control["id"]))
        seen.add(control["id"])
        pack["controls"].append(control)
    return pack


def _signature(folder: str) -> Any:
    try:
        names = sorted(name for name in os.listdir(folder)
                       if name == LIBRARY_FILE or _PACK_FILE.match(name))
    except OSError:
        return None
    found = []
    for name in names:
        try:
            status = os.stat(os.path.join(folder, name))
        except OSError:
            continue
        found.append((name, status.st_mtime_ns, status.st_size))
    return tuple(found)


def _read(folder: str) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    """(the packs that are right, by id; the files that are wrong, with the reason)."""
    folder = folder or default_dir()
    signature = _signature(folder)
    if signature is None:
        return {}, []
    with _lock:
        cached = _cache.get(folder)
        if cached is not None and cached[0] == signature:
            return cached[1], cached[2]
    library, wrong = _library(folder)
    packs = {}  # type: Dict[str, Dict[str, Any]]
    invalid = []  # type: List[Dict[str, Any]]
    for name, _, _ in signature:
        found = _PACK_FILE.match(name)
        if not found:
            continue
        ident = found.group(1)
        try:
            with open(os.path.join(folder, name), "r", encoding="utf-8") as handle:
                pack = load_pack_text(handle.read(), library, name, wrong)
            if pack["id"] != ident:
                raise PackError("%s holds the pack %s; name the file pack.%s.yaml."
                                % (name, pack["id"], pack["id"]))
            if ident in packs:
                raise PackError("%s holds the pack %s, which %s holds too; keep one of "
                                "the two files." % (name, ident, packs[ident]["file"]))
        except PackError as err:
            invalid.append({"id": ident, "file": name, "status": "invalid",
                            "reason": str(err)})
            continue
        except (OSError, UnicodeError) as err:
            invalid.append({"id": ident, "file": name, "status": "invalid",
                            "reason": "%s cannot be read: %s" % (name,
                                                                 " ".join(str(err).split()))})
            continue
        pack["file"] = name
        packs[ident] = pack
    with _lock:
        _cache[folder] = (signature, packs, invalid)
    return packs, invalid


def load_packs(folder: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Every pack in `folder` that is right, by id. Files are read again only when one
    changed. A folder that does not exist has no packs. A file that is wrong is left out
    and never raises here: `invalid_packs` lists it."""
    return _read(folder or default_dir())[0]


def invalid_packs(folder: Optional[str] = None) -> List[Dict[str, Any]]:
    """The pack files that are wrong: `{"id", "file", "status": "invalid", "reason"}`,
    where `id` comes from the file name."""
    return [dict(entry) for entry in _read(folder or default_dir())[1]]


def pack_ids(folder: Optional[str] = None) -> List[str]:
    return sorted(load_packs(folder))


def get_pack(pack_id: Any, folder: Optional[str] = None) -> Dict[str, Any]:
    """A pack that can be used. Raises `PackError` for one whose file is wrong and
    `UnknownPack` for an id no file has."""
    packs, invalid = _read(folder or default_dir())
    if isinstance(pack_id, str) and pack_id in packs:
        return packs[pack_id]
    for entry in invalid:
        if entry["id"] == pack_id:
            raise PackError("The pack %s cannot be used until its file is fixed: %s The "
                            "other packs are not affected." % (pack_id, entry["reason"]))
    raise UnknownPack(pack_id, sorted(packs))


def brief(pack: Mapping[str, Any]) -> Dict[str, Any]:
    """A pack as it appears in the list."""
    items = [item for control in pack["controls"] for item in control["evidence"]]
    return {"id": pack["id"], "status": "ok", "reason": None, "file": pack.get("file"),
            "title": pack["title"], "framework": pack["framework"],
            "version": pack["version"], "summary": pack["summary"],
            "controls": len(pack["controls"]), "evidence_items": len(items),
            "query_items": sum(1 for item in items if item["type"] == "query"),
            "platform_items": sum(1 for item in items if item["type"] == "platform")}


def invalid_brief(entry: Mapping[str, Any]) -> Dict[str, Any]:
    """A pack file that is wrong, in the shape of a row of the list: the same keys as a
    good one, with `status: "invalid"`, the reason, and nothing counted."""
    return {"id": entry["id"], "status": "invalid", "reason": entry["reason"],
            "file": entry["file"], "title": entry["id"], "framework": None, "version": None,
            "summary": None, "controls": 0, "evidence_items": 0, "query_items": 0,
            "platform_items": 0}


def view(pack: Mapping[str, Any]) -> Dict[str, Any]:
    """A pack in full: every control with its evidence items."""
    out = brief(pack)
    out["control_count"] = out.pop("controls")
    out["controls"] = [
        {"id": control["id"], "title": control["title"],
         "description": control["description"], "rule_tags": list(control["rule_tags"]),
         "rule_ids": list(control["rule_ids"]),
         "evidence": [{"id": item["id"], "title": item["title"], "type": item["type"],
                       "why": item["why"], "query": item["query"], "source": item["source"],
                       "sources": list(item.get("sources") or []),
                       "needs": PLATFORM_SOURCES.get(item["source"])}
                      for item in control["evidence"]]}
        for control in pack["controls"]]
    return out
