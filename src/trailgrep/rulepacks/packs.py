"""Rule packs: the folders under `rules/`, and installing them into the metadata store.

A pack is one folder with a `pack.yaml` (id, name, description, version, source_types,
maintainer) and one YAML file per rule below it. The number of rules is counted, never
written down.

    list_packs()                         # what is shipped
    load_pack("aws")                     # one pack with its rule documents
    install_pack(store, "aws")           # create or update the rules, in staging
    pack_status(store)                   # installed version, update_available, what differs

Installing never throws away a local edit. The pack record (store kind `rule_packs`) keeps
a digest of every rule as it was installed. A stored rule whose content no longer matches
that digest was edited here; it is reported under `changed` and left alone unless
`force=True`. Status changes (staging, active, paused) are not edits.

That holds for an edit made while the install runs as well. An install reads the rules
of the pack once and then walks them, which takes a while for a few hundred rules. Every
write carries the version of the rule it was decided on, so the store refuses it when the
rule was edited, promoted, paused or deleted since. The rule is then read again inside
one store transaction and sorted again from what is stored there (`_on_current`): an
edit made meanwhile is kept and reported like any other edit, and the status that is kept
or checked is the one the rule has at that moment.

A rule that a newer pack no longer ships is taken out by the next install: deleted when
nobody edited it (`removed`), kept and paused when somebody did (`kept_modified`). Whether
somebody did is looked at when the rule is taken out, inside one transaction of the store
with the delete: the rule, its exceptions and its override as they are at that moment
(`_retire_one`). Whether an update is waiting is decided by those digests, rule by rule,
and not by the version in `pack.yaml`: `update_available` is true as soon as the shipped
rules differ from the installed ones.

Two installs of one pack at the same moment do not write the pack record over each
other. The record is written with the version it was read with; the install that finds
it changed goes through the pack once more inside one transaction of the store and
writes the record from what it finds there (`install_pack`).

A stored rule may only carry rule keys, so the pack id and version go into the rule's own
`pack` and `version` keys, and everything else about the installation lives in the pack
record.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

from trailgrep.core import yamlnumber
from trailgrep.core.promotion import ACTIVE, Refused, settle, status_of
from trailgrep.store.errors import DuplicateError, NotFoundError, VersionConflictError

from .check import rule_files

__all__ = ["PackError", "rules_root", "list_packs", "load_pack", "install_pack", "set_pack_status",
           "pack_status", "update_available",
           "pack_detail", "coverage", "coverage_table", "TACTICS", "RULE_STATUSES"]

PACK_FILE = "pack.yaml"
PACK_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
RULE_STATUSES = ("staging", "active", "paused")
TACTICS = ("reconnaissance", "resource-development", "initial-access", "execution", "persistence",
           "privilege-escalation", "defense-evasion", "credential-access", "discovery",
           "lateral-movement", "collection", "command-and-control", "exfiltration", "impact")

#: PyYAML's C parser where there is one, with the limit on whole numbers (`yamlnumber`).
_LOADER = yamlnumber.FastLoader
_SPAN = re.compile(r"^([0-9]+)([smhd])$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_DURATIONS = ("window", "every", "dedup", "within")
#: Keys that do not count as the content of a rule when two versions are compared.
_NOT_CONTENT = frozenset((
    "status", "pack", "version", "created_at", "updated_at", "created_by", "updated_by",
    "managed_by", "sync_path", "promoted_at", "promoted_by", "demoted_at", "demoted_by",
    "mode", "plan", "stats", "error", "kind",
))
#: Rule types that the rest of the rule already says, so that leaving the key out is the
#: same rule. First-seen rules were stored without `type` before the store accepted it.
_IMPLIED_TYPES = ("query", "new_value")
_TECHNIQUE = re.compile(r"^attack\.(t[0-9]{4}(?:\.[0-9]{3})?)$")
_CACHE: Dict[str, Tuple[Tuple[int, float, int], Dict[str, Any]]] = {}


class PackError(Exception):
    """A pack that does not exist (`code="not_found"`) or cannot be read (`"invalid"`)."""

    def __init__(self, message: str, code: str = "invalid"):
        Exception.__init__(self, message)
        self.code = code


# ---------------------------------------------------------------------------------- reading

def rules_root(root: Optional[str] = None) -> str:
    """The folder that holds the packs: `root`, else `TRAILGREP_RULES_DIR`, else the `rules`
    folder of this checkout."""
    if root:
        return str(root)
    configured = os.environ.get("TRAILGREP_RULES_DIR")
    if configured:
        return configured
    from trailgrep.core.resources import shipped_dir
    found = shipped_dir("rules")      # the checkout's folder, else the copy inside a wheel
    if found:
        return found
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(here))), "rules")


def _read_yaml(path: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return yaml.load(handle, Loader=_LOADER)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as err:
        # UnicodeDecodeError: a file saved in another encoding than UTF-8.
        raise PackError("%s cannot be read: %s" % (path, err))


def _plain(value: Any) -> Any:
    """The value with dates turned into text, so that it can be stored as JSON."""
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    return value


def _meta(folder: str) -> Optional[Dict[str, Any]]:
    path = os.path.join(folder, PACK_FILE)
    if not os.path.isfile(path):
        return None
    doc = _read_yaml(path)
    if not isinstance(doc, dict):
        raise PackError("%s must be a mapping" % path)
    pack_id = str(doc.get("id") or os.path.basename(folder))
    if not PACK_ID.match(pack_id):
        raise PackError("%s: id %r must be lower-case letters, digits, . _ -" % (path, pack_id))
    sources = doc.get("source_types") or []
    if not isinstance(sources, list):
        raise PackError("%s: source_types must be a list" % path)
    return {
        "id": pack_id,
        "name": str(doc.get("name") or pack_id),
        "description": " ".join(str(doc.get("description") or "").split()),
        "version": str(doc.get("version") if doc.get("version") is not None else "0"),
        "source_types": [str(item) for item in sources],
        "maintainer": str(doc.get("maintainer") or ""),
        "rule_count": len(rule_files([folder])),
        "path": folder,
    }


def list_packs(root: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every pack below `root`, ordered by id. Folders without a `pack.yaml` are not packs."""
    base = rules_root(root)
    if not os.path.isdir(base):
        return []
    found: Dict[str, Dict[str, Any]] = {}
    for name in sorted(os.listdir(base)):
        folder = os.path.join(base, name)
        if name.startswith((".", "_")) or not os.path.isdir(folder):
            continue
        meta = _meta(folder)
        if meta is None:
            continue
        if meta["id"] in found:
            raise PackError("pack id %r is used by %s and %s"
                            % (meta["id"], found[meta["id"]]["path"], folder))
        found[meta["id"]] = meta
    return [found[key] for key in sorted(found)]


def _signature(files: Sequence[str]) -> Tuple[int, float, int]:
    newest, size = 0.0, 0
    for path in files:
        info = os.stat(path)
        newest = max(newest, info.st_mtime)
        size += info.st_size
    return len(files), newest, size


def load_pack(id: str, root: Optional[str] = None) -> Dict[str, Any]:
    """One pack: its `pack.yaml` fields, `rule_count` and `rules`, the rule documents in
    file order. Raises `PackError` when there is no such pack or a rule file is broken."""
    if not isinstance(id, str) or not PACK_ID.match(id):
        raise PackError("no such rule pack", "not_found")
    meta = next((pack for pack in list_packs(root) if pack["id"] == id), None)
    if meta is None:
        raise PackError("no such rule pack: %s" % id, "not_found")
    files = rule_files([meta["path"]])
    signature = _signature(files + [os.path.join(meta["path"], PACK_FILE)])
    cached = _CACHE.get(meta["path"])
    if cached is not None and cached[0] == signature:
        return cached[1]
    rules: List[Dict[str, Any]] = []
    seen: Dict[str, str] = {}
    for path in files:
        doc = _read_yaml(path)
        if not isinstance(doc, dict) or not isinstance(doc.get("id"), str):
            raise PackError("%s is not a rule: it needs a mapping with an id" % path)
        if doc["id"] in seen:
            raise PackError("rule id %s is in %s and %s" % (doc["id"], seen[doc["id"]], path))
        seen[doc["id"]] = path
        rules.append(_plain(doc))
    pack = dict(meta, rules=rules, rule_count=len(rules))
    _CACHE[meta["path"]] = (signature, pack)
    return pack


# ------------------------------------------------------------------------------- comparing

def _seconds(value: Any) -> Any:
    match = _SPAN.match(value.strip()) if isinstance(value, str) else None
    return int(match.group(1)) * _UNIT[match.group(2)] if match else value


def content(doc: Dict[str, Any]) -> Dict[str, Any]:
    """What a rule says, in a form where two spellings of the same rule are equal: no
    status, no bookkeeping keys, no empty values, durations in seconds, text trimmed, and
    no `type` that only repeats what the other keys say (`query`, and `new_value`, which
    a rule with `fields` is with or without the word)."""
    out: Dict[str, Any] = {}
    for key, value in doc.items():
        if key in _NOT_CONTENT or value in (None, "", [], {}):
            continue
        if key == "type" and value in _IMPLIED_TYPES:
            continue
        if key in _DURATIONS:
            value = _seconds(value)
        elif isinstance(value, str):
            value = value.strip()
        out[key] = value
    return out


def digest(doc: Dict[str, Any]) -> str:
    text = json.dumps(content(doc), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _actor_name(actor: Any) -> str:
    if actor is None:
        return "system"
    if isinstance(actor, str):
        return actor
    if isinstance(actor, dict):
        return str(actor.get("username") or actor.get("name") or actor.get("id") or "system")
    for name in ("username", "name", "id"):
        value = getattr(actor, name, None)
        if isinstance(value, str) and value:
            return value
    return "system"


def _iso(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


# ------------------------------------------------------------------------------ installing

def _compare(pack: Dict[str, Any], record_body: Optional[Dict[str, Any]],
             stored: Dict[str, Dict[str, Any]]) -> Dict[str, List[str]]:
    """Sort the rules of a pack by what an install would do with them.

    new: shipped, not in the store. same: stored content equals the shipped content.
    outdated: stored as installed, and the pack has moved on. changed: stored content is
    neither what was installed nor what is shipped. removed: installed from this pack
    earlier, no longer shipped, still in the store and still this pack's (its `pack` key
    names the pack, and no rule sync manages it). kept_modified: no longer shipped, kept
    by an earlier install because it was edited here, and still in the store.

    stored: rule id -> body, for at least the ids of `_pack_ids`.
    """
    hashes = (record_body or {}).get("hashes") or {}
    out: Dict[str, List[str]] = {"new": [], "same": [], "outdated": [], "changed": [],
                                 "removed": [], "kept_modified": []}
    shipped = set()
    for doc in pack["rules"]:
        rule_id = doc["id"]
        shipped.add(rule_id)
        out[_kind(doc, stored.get(rule_id), hashes, pack["id"])].append(rule_id)
    kept = set((record_body or {}).get("kept_modified") or ())
    done = set(shipped)
    for rule_id in list((record_body or {}).get("rules") or []) + sorted(kept):
        if rule_id in done:
            continue
        done.add(rule_id)
        body = stored.get(rule_id)
        if body is None:
            continue                         # deleted here since; nothing is left to do
        if rule_id in kept:
            out["kept_modified"].append(rule_id)
        elif body.get("pack") == pack["id"] and body.get("managed_by") != "sync":
            out["removed"].append(rule_id)
        # else the rule is someone else's now: another pack's, or a rule sync's
    return out


def _kind(doc: Dict[str, Any], body: Optional[Dict[str, Any]], hashes: Dict[str, str],
          pack_id: str) -> str:
    """What an install does with the shipped rule `doc`: `new`, `same`, `outdated` or
    `changed`, as `_compare` describes them. body: the stored rule, None without one.
    hashes: the digests recorded when the pack was installed."""
    if body is None:
        return "new"
    now_digest = digest(body)
    if now_digest == digest(doc):
        return "same"
    if hashes.get(doc["id"]) == now_digest and body.get("pack") == pack_id:
        return "outdated"
    return "changed"


def _on_current(store: Any, rule_id: str, seen: Any, act: Callable[[Any], Any]) -> Any:
    """Run `act(record)` on the rule as it is stored. `act` decides from the record it
    is given (None: there is no such rule) and writes with the version of that record.

    seen: the copy that was read when the install began. The rule may have been edited,
    promoted, paused, deleted or created since then; the store then refuses the write
    (the version moved, the rule is gone, the id is taken) and has changed nothing.
    `act` then runs once more inside one transaction of the store, on the rule as it is
    read there: nothing changes it between that read and the write, in this process or
    in another one on the same data directory."""
    try:
        return act(seen)
    except (VersionConflictError, NotFoundError, DuplicateError):
        with store.transaction():
            return act(store.find("rules", rule_id))


def _pack_ids(pack: Dict[str, Any], record_body: Optional[Dict[str, Any]]) -> List[str]:
    """Every rule id a comparison looks at: the shipped rules, the installed ones and
    the ones an earlier install kept."""
    body = record_body or {}
    return [doc["id"] for doc in pack["rules"]] + list(body.get("rules") or []) \
        + list(body.get("kept_modified") or [])


def _rule_records(store: Any, ids: Iterable[str]) -> Dict[str, Any]:
    wanted = set(ids)
    return {record.id: record for record in store.list_all("rules") if record.id in wanted}


def _stored_rules(store: Any, ids: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    return {rule_id: record.body for rule_id, record in _rule_records(store, ids).items()}


def _retire_one(store: Any, rule_id: str, seen: Any, known: Optional[str],
                tuned: Callable[[str], Any], actor: Any, can_promote: bool,
                when: Optional[str] = None) -> Optional[str]:
    """Take one rule that the pack no longer ships out of the store. Returns the list of
    the result it goes in (`removed`, `kept_modified`, `needs_promote`), or None when
    nothing is left to do.

    The rule, its exceptions and its override are read, and the rule is deleted or
    paused, inside one transaction of the store. So the rule is judged as it is at that
    moment, with what hangs on it: an edit, a promotion, an exception or an override
    that was answered before is seen, and one that comes after finds the rule gone or
    paused. Adding an exception (`RuleBook.add_exception`) and setting an override
    (`Tuning.set_override`) check the rule and write inside such a transaction as well,
    which is why neither can fall between the look and the delete.

    Whether this caller may delete or pause the rule is asked of
    `trailgrep.core.promotion.settle`, as for every other write of a rule: without
    `rules:promote` a rule that is not in staging is not deleted, and an active one is
    not paused.

    seen: the rule as it was read when the install began. known: its digest as it was
    installed, when one was kept. tuned: says whether a rule id has an override. when:
    the time of the install (RFC 3339); now when left out.
    """
    with store.transaction():
        record = store.find("rules", rule_id)
        if record is None:
            return None                      # deleted here meanwhile; nothing is left to do
        if record.body.get("pack") != seen.body.get("pack") \
                or record.body.get("managed_by") == "sync":
            return None                      # someone else's by now: another pack's, a sync's
        state = record.body.get("status") or "active"
        edited = (digest(record.body) != known) if known else record.version != 1
        edited = edited or bool(store.list_all("rule_exceptions", {"rule_id": rule_id})) \
            or bool(tuned(rule_id))
        who = _actor_name(actor)
        try:
            _, stamps = settle(record.body, "paused" if edited else None, can_promote, who,
                               when or _iso(time.time()))
        except Refused:
            return "needs_promote"
        if not edited:
            store.delete("rules", rule_id, version=record.version, actor=actor)
            return "removed"
        if state != "paused":
            store.patch("rules", rule_id, dict(stamps, status="paused", updated_by=who),
                        version=record.version, actor=actor)
        return "kept_modified"


def _retire(store: Any, gone: Sequence[str], records: Dict[str, Any],
            installed: Dict[str, str], tuned: Any, actor: Any, can_promote: bool,
            result: Dict[str, Any], when: Optional[str] = None) -> List[str]:
    """Take out of the store the rules a pack no longer ships. Returns the ids that
    were left as they are and so still belong to the installation.

    A rule nobody edited is deleted and listed under `removed`. A rule that was edited
    is kept, paused, and listed under `kept_modified`. Edited means: its content is not
    the digest recorded when it was installed; or it has an exception or an override
    (`tuned`); or, for a rule installed before digests of such rules were kept, anything
    was written to it after it was created.

    Deleting a rule that is not in staging and pausing an active rule need
    `rules:promote`, as they do one rule at a time. Without it such a rule is left
    untouched and listed under `needs_promote`.

    Each rule is judged as it is stored when it is deleted or paused, together with its
    exceptions and its override (`_retire_one`): a rule that was edited or tuned while
    the install runs is kept, and one promoted meanwhile is not deleted or paused by a
    caller who may not promote.
    """
    is_tuned = tuned if callable(tuned) else set(tuned or ()).__contains__
    left: List[str] = []
    for rule_id in gone:
        try:
            done = _retire_one(store, rule_id, records[rule_id], installed.get(rule_id),
                               is_tuned, actor, can_promote, when)
        except Exception as err:  # noqa: BLE001 - one refused rule must not stop the rest
            result["errors"].append({"id": rule_id, "message": str(err)})
            left.append(rule_id)
            continue
        if done is not None:
            result[done].append(rule_id)
        if done == "needs_promote":
            left.append(rule_id)
    return left


def install_pack(store: Any, id: str, status: str = "staging", actor: Any = None,
                 force: bool = False, root: Optional[str] = None, can_promote: bool = True,
                 now: Optional[float] = None, tuned: Any = ()) -> Dict[str, Any]:
    """Install or upgrade a pack. Returns what happened to each rule.

    status: the status of rules that are created; rules that exist keep theirs.
    force: overwrite rules that were edited here with the shipped version.
    can_promote: False for a caller without `rules:promote`. Such a caller cannot create
    active rules, and an active rule whose content it replaces goes back to staging,
    which is what editing the rule by hand would do. It also cannot delete a rule that
    is not in staging or pause an active one (see `_retire`).
    tuned: ids of rules that have a severity or dedup override, or a function that
    says so for one rule id (it is asked when the rule is about to be taken out, so it
    sees an override set while the install runs). They count as edited.

    The result lists rule ids under `created`, `updated`, `unchanged`, `changed` (shipped,
    edited here and kept as they are), `removed` (no longer shipped, never edited, now
    deleted), `kept_modified` (no longer shipped, edited here, kept and paused),
    `needs_promote` (no longer shipped, left untouched because the caller may not
    promote), `demoted` and `errors` (`[{"id", "message"}]`, rules the store refused).

    Two installs of one pack at the same moment: the pack record is written with the
    version it was read with. The install that finds it changed (another install, or a
    change of the status of the whole pack, wrote it meanwhile) has not written it. It
    goes through the pack once more, inside one transaction of the store, on the record
    and the rules as the other one left them, and writes the record from that. Its
    result says what both of its passes did.
    """
    if status not in RULE_STATUSES:
        raise ValueError("status must be one of %s" % ", ".join(RULE_STATUSES))
    if status == "active" and not can_promote:
        raise PermissionError("installing rules as active needs the permission rules:promote")
    pack = load_pack(id, root)
    options = (status, actor, force, can_promote, now, tuned)
    result, written = _install(store, pack, options)
    if not written:
        with store.transaction():
            result, _ = _install(store, pack, options, result)
    return result


def _install(store: Any, pack: Dict[str, Any], options: Tuple[Any, ...],
             earlier: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], bool]:
    """One pass of `install_pack` over the loaded `pack`. Returns the result, and
    whether the pack record was written: False when it is no longer the record this
    pass began with, and then nothing was written to it.

    earlier: the result of the pass before this one, for the pass that runs inside a
    transaction because the first found the record changed. Nothing can change the
    record under that one.
    """
    status, actor, force, can_promote, now, tuned = options
    record = store.find("rule_packs", pack["id"])
    previous = dict(record.body) if record is not None else None
    records = _rule_records(store, _pack_ids(pack, previous))
    stored = {rule_id: found.body for rule_id, found in records.items()}
    # The plan says which rules are no longer shipped. The shipped ones are sorted one
    # by one below, each from the rule as it is stored when it is written.
    plan = _compare(pack, previous, stored)
    old_hashes = (previous or {}).get("hashes") or {}
    who = _actor_name(actor)
    result: Dict[str, Any] = {
        "id": pack["id"], "name": pack["name"], "version": pack["version"],
        "previous_version": (previous or {}).get("version"), "forced": bool(force),
        "created": [], "updated": [], "unchanged": [], "changed": [],
        "removed": [], "kept_modified": [], "needs_promote": [], "demoted": [], "errors": [],
    }
    hashes: Dict[str, str] = {}
    installed = set((previous or {}).get("rules") or ())
    refused: List[str] = []         # installed, without a digest, and not written now
    moment = time.time() if now is None else now
    for doc in pack["rules"]:
        rule_id = doc["id"]
        upstream = digest(doc)

        def place(found: Any, doc: Dict[str, Any] = doc) -> Tuple[str, bool]:
            """Create, replace or leave one shipped rule, judged from `found`, the stored
            rule (None: there is none). Returns the list of the result it goes in, and
            whether an active rule went back to staging."""
            rule_id = doc["id"]
            old = found.body if found is not None else None
            kind = _kind(doc, old, old_hashes, pack["id"])
            body = dict(doc, pack=pack["id"], version=pack["version"], updated_by=who)
            if kind == "new":
                body["status"], stamps = settle(None, status, can_promote, who, _iso(moment))
                body.update((key, value) for key, value in stamps.items() if value is not None)
                store.create("rules", body, actor=actor, id=rule_id)
                return "created", False
            if kind == "changed" and not force:
                return "changed", False
            if kind == "same":                      # only the labels may differ
                labels = {"pack": pack["id"], "version": pack["version"]}
                if any(old.get(key) != value for key, value in labels.items()):
                    # A rule that comes into this pack is muted by its maintenance
                    # windows from then on: refused for an active rule without promote.
                    settle(old, status_of(old), can_promote, who, _iso(moment),
                           rerouted=("pack",) if old.get("pack") != pack["id"] else ())
                    store.patch("rules", rule_id, labels, version=found.version, actor=actor)
                return "unchanged", False
            # A rewrite changes what the rule detects. What that does to its status, and
            # the stamps the rule keeps, is asked where every writer of a rule asks.
            body["status"], stamps = settle(old, old.get("status") or status, can_promote,
                                            who, _iso(moment), changed=True)
            body.update((key, value) for key, value in stamps.items() if value is not None)
            store.update("rules", rule_id, body, version=found.version, actor=actor)
            return "updated", status_of(old) == ACTIVE and body["status"] != ACTIVE \
                and not can_promote

        try:
            done, demoted = _on_current(store, rule_id, records.get(rule_id), place)
        except Exception as err:  # noqa: BLE001 - one refused rule must not stop the rest
            if rule_id in plan["same"]:
                result["unchanged"].append(rule_id)
            result["errors"].append({"id": rule_id, "message": str(err)})
            # Not written, so it is the pack rule it was: with the digest it was
            # installed with, the next install finds it behind and writes it then.
            # Without it the rule would be taken for one that was edited here.
            if old_hashes.get(rule_id):
                hashes[rule_id] = old_hashes[rule_id]
            elif rule_id in installed:
                refused.append(rule_id)
            continue
        result[done].append(rule_id)
        if demoted:
            result["demoted"].append(rule_id)
        hashes[rule_id] = (old_hashes.get(rule_id) or upstream) if done == "changed" \
            else upstream
    left = _retire(store, plan["removed"], records, old_hashes, tuned, actor, can_promote,
                   result, _iso(moment))
    for rule_id in left:                     # still installed: keep what is known of them
        if old_hashes.get(rule_id):
            hashes[rule_id] = old_hashes[rule_id]
    if earlier is not None:
        _with_earlier(result, earlier)
    pack_body = {
        "id": pack["id"], "name": pack["name"], "version": pack["version"], "status": "installed",
        "rules": sorted(set(hashes) | set(left) | set(refused)), "hashes": hashes,
        "changed": sorted(result["changed"]), "removed": sorted(result["removed"]),
        "kept_modified": sorted(set(plan["kept_modified"]) | set(result["kept_modified"])),
        "rule_status": status, "installed_at": _iso(moment), "installed_by": who,
    }
    try:
        if record is None:
            store.create("rule_packs", pack_body, actor=actor, id=pack["id"])
        else:
            store.update("rule_packs", pack["id"], pack_body, version=record.version,
                         actor=actor)
    except (VersionConflictError, NotFoundError, DuplicateError):
        if earlier is not None:
            raise
        return result, False
    result["status"] = "installed"
    result["rule_count"] = pack["rule_count"]
    return result, True


def _with_earlier(result: Dict[str, Any], earlier: Dict[str, Any]) -> None:
    """Add to `result`, the second pass of an install, what its first pass did.

    A rule the first pass created or replaced is `unchanged` for the second; it is
    reported as created or updated, which is what this install did to it. What the first
    pass deleted or sent back to staging is not seen by the second at all. Everything
    else is as the second pass found it: that is how the rules are now.
    """
    for name in ("created", "updated"):
        for rule_id in earlier[name]:
            if rule_id in result["unchanged"]:
                result["unchanged"].remove(rule_id)
                result[name].append(rule_id)
    for name in ("removed", "demoted"):
        result[name].extend(rule_id for rule_id in earlier[name]
                            if rule_id not in result[name])
    result["previous_version"] = earlier["previous_version"]


def set_pack_status(store: Any, id: str, status: str, actor: Any = None,
                    can_promote: bool = True, root: Optional[str] = None,
                    now: Optional[float] = None) -> Dict[str, Any]:
    """Give every installed rule of a pack one status: turn a pack on, back to staging,
    or pause it, in one step. Rules that already have the status are left alone.

    Making rules active needs `rules:promote`, like promoting them one at a time, and so
    do pausing a pack that has an active rule and sending a pack that has an active or
    a paused rule back to staging: for a caller without it the request is refused
    (`Refused`, a `PermissionError`) before a rule is touched. The result lists rule ids
    under `changed`, `unchanged` and `errors`.

    Each rule is given the status as it is stored at that moment (`_on_current`), and
    what the caller may do to it is asked then (`trailgrep.core.promotion.settle`). A
    rule that someone promoted or paused after the pack was read is active or paused by
    then: a caller who may not promote does not change it, and it is named under
    `errors`. A rule that stops being active carries the mark of that from then on."""
    if status not in RULE_STATUSES:
        raise ValueError("status must be one of %s" % ", ".join(RULE_STATUSES))
    if status == "active" and not can_promote:
        raise PermissionError("making rules active needs the permission rules:promote")
    pack = load_pack(id, root)
    record = store.find("rule_packs", pack["id"])
    if record is None:
        raise PackError("The pack %s is not installed. Install it first." % pack["id"],
                        "not_installed")
    records = _rule_records(store, record.body.get("rules") or ())
    who = _actor_name(actor)
    moment = _iso(time.time() if now is None else now)
    for found in records.values():
        try:
            settle(found.body, status, can_promote, who, moment)
        except Refused:
            raise Refused(
                "Pausing a pack that has an active rule needs the permission rules:promote."
                if status == "paused" else
                "Sending a pack that has an active or a paused rule back to staging needs "
                "the permission rules:promote.")
    result: Dict[str, Any] = {"id": pack["id"], "name": pack["name"], "rule_status": status,
                              "changed": [], "unchanged": [], "errors": []}

    def give(found: Any, rule_id: str) -> str:
        if found is None:
            raise NotFoundError("no rule with id %r" % rule_id, kind="rules", id=rule_id)
        if found.body.get("status") == status:
            return "unchanged"
        # Refused for a rule that was promoted or paused while the pack was being set.
        kept, stamps = settle(found.body, status, can_promote, who, moment)
        store.patch("rules", rule_id, dict(stamps, status=kept, updated_by=who),
                    version=found.version, actor=actor)
        return "changed"

    for rule_id in sorted(records):
        try:
            done = _on_current(store, rule_id, records[rule_id],
                               lambda found, rule_id=rule_id: give(found, rule_id))
        except Exception as err:  # noqa: BLE001 - one refused rule must not stop the rest
            result["errors"].append({"id": rule_id, "message": str(err)})
            continue
        result[done].append(rule_id)
    store.patch("rule_packs", pack["id"], {"rule_status": status}, actor=actor)
    return result


# ---------------------------------------------------------------------------------- status

def _status_entry(meta: Dict[str, Any], record_body: Optional[Dict[str, Any]],
                  plan: Optional[Dict[str, List[str]]]) -> Dict[str, Any]:
    entry = {key: meta[key] for key in ("id", "name", "description", "version", "source_types",
                                        "maintainer", "rule_count")}
    entry.update({"installed_version": None, "installed_at": None, "status": "available",
                  "update_available": False, "update": _update_counts(None),
                  "added": [], "changed": [], "removed": [], "outdated": [],
                  "kept_modified": []})
    if record_body is None or plan is None:
        return entry
    entry.update({
        "installed_version": record_body.get("version"),
        "installed_at": record_body.get("installed_at"),
        "added": list(plan["new"]), "changed": list(plan["changed"]),
        "removed": list(plan["removed"]), "outdated": list(plan["outdated"]),
        "kept_modified": list(plan["kept_modified"]), "update": _update_counts(plan),
    })
    behind = _behind(meta, record_body, plan)
    entry["update_available"] = behind
    entry["status"] = "update_available" if behind else "installed"
    return entry


def _behind(meta: Dict[str, Any], record_body: Dict[str, Any],
            plan: Dict[str, List[str]]) -> bool:
    return bool(str(record_body.get("version")) != str(meta["version"]) or plan["new"]
                or plan["outdated"] or plan["removed"])


def update_available(pack: Dict[str, Any], record_body: Optional[Dict[str, Any]],
                     stored: Dict[str, Dict[str, Any]]) -> bool:
    """Whether installing the loaded `pack` again would change anything, for a caller
    that has the pack record and the stored rules (id -> body) at hand. False for a pack
    that is not installed."""
    if record_body is None:
        return False
    return _behind(pack, record_body, _compare(pack, record_body, stored))


def _update_counts(plan: Optional[Dict[str, List[str]]]) -> Dict[str, int]:
    """What the next install would do, in numbers: rules it creates, rules it replaces
    with the shipped content, and rules it takes out because the pack dropped them."""
    plan = plan or {}
    return {"new": len(plan.get("new") or ()), "changed": len(plan.get("outdated") or ()),
            "removed": len(plan.get("removed") or ())}


def pack_status(store: Any, root: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every shipped pack with its installation state, ordered by id.

    For an installed pack: `installed_version`, `added` (shipped rules that are not in the
    store), `changed` (rules edited here), `outdated` (rules the next install will update),
    `removed` (installed rules the pack no longer ships; the next install takes them out)
    and `kept_modified` (rules an earlier install kept, paused, because they were edited
    here). `update_available` says whether an install would change anything, and `update`
    counts it: `{"new", "changed", "removed"}`, the sizes of `added`, `outdated` and
    `removed`. Both come from comparing rule content, so they are right when the pack
    changed without a new version number. `status` is `available`, `installed` or
    `update_available`. A pack that was installed and is no longer shipped is listed with
    `status: "installed"`, `version: None` and all its rules as `removed`.
    """
    records = {record.id: record.body for record in store.list_all("rule_packs")}
    all_rules: Optional[Dict[str, Dict[str, Any]]] = None
    out: List[Dict[str, Any]] = []
    shipped = set()
    for meta in list_packs(root):
        shipped.add(meta["id"])
        body = records.get(meta["id"])
        if body is None:
            out.append(_status_entry(meta, None, None))
            continue
        if all_rules is None:
            all_rules = {record.id: record.body for record in store.list_all("rules")}
        pack = load_pack(meta["id"], root)
        out.append(_status_entry(pack, body, _compare(pack, body, all_rules)))
    for pack_id in sorted(set(records) - shipped):
        body = records[pack_id]
        out.append({
            "id": pack_id, "name": body.get("name") or pack_id, "description": "",
            "version": None, "source_types": [], "maintainer": "", "rule_count": 0,
            "installed_version": body.get("version"), "installed_at": body.get("installed_at"),
            "status": "installed", "update_available": False,
            "update": _update_counts(None), "added": [], "changed": [], "outdated": [],
            "removed": list(body.get("rules") or []),
            "kept_modified": list(body.get("kept_modified") or []),
        })
    return sorted(out, key=lambda entry: entry["id"])


def _techniques(doc: Dict[str, Any]) -> List[str]:
    found = []
    for tag in doc.get("tags") or []:
        match = _TECHNIQUE.match(str(tag))
        if match:
            found.append(match.group(1).upper())
    return found


def _tactics(doc: Dict[str, Any]) -> List[str]:
    tags = [str(tag)[len("attack."):] for tag in doc.get("tags") or []
            if str(tag).startswith("attack.")]
    return [tag for tag in tags if tag in TACTICS]


def pack_detail(store: Any, id: str, root: Optional[str] = None) -> Dict[str, Any]:
    """The status entry of one pack plus `rules`, one summary per shipped rule with its
    `state`: `not_installed`, `installed`, `outdated` or `changed`."""
    pack = load_pack(id, root)
    record = store.find("rule_packs", pack["id"])
    body = dict(record.body) if record is not None else None
    stored = _stored_rules(store, _pack_ids(pack, body))
    plan = _compare(pack, body, stored)
    entry = _status_entry(pack, body, plan if body is not None else None)
    state = {}
    for name, label in (("new", "not_installed"), ("same", "installed"),
                        ("outdated", "outdated"), ("changed", "changed")):
        for rule_id in plan[name]:
            state[rule_id] = label
    entry["rules"] = [{
        "id": doc["id"], "name": doc.get("name"), "severity": doc.get("severity"),
        "description": " ".join(str(doc.get("description") or "").split()),
        "tactics": _tactics(doc), "techniques": _techniques(doc),
        "source_types": list(doc.get("data_sources") or []),
        "state": state.get(doc["id"], "not_installed"),
        "status": (stored.get(doc["id"]) or {}).get("status"),
    } for doc in pack["rules"]]
    return entry


# -------------------------------------------------------------------------------- coverage

def tactic_title(tactic: str) -> str:
    """`defense-evasion` -> `Defense evasion`."""
    return tactic.replace("-", " ").capitalize()


def coverage(root: Optional[str] = None, packs: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """ATT&CK coverage counted from the rules' tags.

    Returns `{"packs": [{"id", "name", "rule_count", "technique_count"}], "tactics":
    [{"tactic", "name", "rules": {pack id: count}}], "techniques": [{"id", "rules": {pack
    id: count}}]}`. A rule counts once under each tactic and each technique it is tagged
    with. packs: pack ids, in the order wanted; all packs when left out.
    """
    wanted = list(packs) if packs is not None else [meta["id"] for meta in list_packs(root)]
    loaded = [load_pack(pack_id, root) for pack_id in wanted]
    by_tactic: Dict[str, Dict[str, int]] = {tactic: {} for tactic in TACTICS}
    by_technique: Dict[str, Dict[str, int]] = {}
    summary = []
    for pack in loaded:
        seen = set()
        for doc in pack["rules"]:
            for tactic in set(_tactics(doc)):
                by_tactic[tactic][pack["id"]] = by_tactic[tactic].get(pack["id"], 0) + 1
            for technique in set(_techniques(doc)):
                seen.add(technique)
                counts = by_technique.setdefault(technique, {})
                counts[pack["id"]] = counts.get(pack["id"], 0) + 1
        summary.append({"id": pack["id"], "name": pack["name"], "rule_count": pack["rule_count"],
                        "technique_count": len(seen)})
    return {
        "packs": summary,
        "tactics": [{"tactic": tactic, "name": tactic_title(tactic), "rules": by_tactic[tactic]}
                    for tactic in TACTICS if by_tactic[tactic]],
        "techniques": [{"id": technique, "rules": by_technique[technique]}
                       for technique in sorted(by_technique)],
    }


def _table(head: List[str], rows: List[List[str]]) -> List[str]:
    lines = ["| %s |" % " | ".join(head), "| %s |" % " | ".join("---" for _ in head)]
    lines.extend("| %s |" % " | ".join(row) for row in rows)
    return lines


def coverage_table(root: Optional[str] = None, packs: Optional[Sequence[str]] = None) -> str:
    """The coverage as Markdown: a table of rules per tactic and a table of rules per
    technique, one column per pack. The documentation page embeds this text, and a test
    keeps the two equal."""
    data = coverage(root, packs)
    ids = [pack["id"] for pack in data["packs"]]
    names = [pack["name"] for pack in data["packs"]]

    def cells(counts: Dict[str, int]) -> List[str]:
        return [str(counts.get(pack_id, 0)) for pack_id in ids]

    lines = _table(["Pack", "Rules", "Techniques"],
                   [[pack["name"], str(pack["rule_count"]), str(pack["technique_count"])]
                    for pack in data["packs"]])
    lines.append("")
    lines.extend(_table(["Tactic"] + names,
                        [[row["name"]] + cells(row["rules"]) for row in data["tactics"]]))
    lines.append("")
    lines.extend(_table(["Technique"] + names,
                        [["`%s`" % row["id"]] + cells(row["rules"]) for row in data["techniques"]]))
    return "\n".join(lines)
