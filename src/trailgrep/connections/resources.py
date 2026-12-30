"""The records behind connections, for automation: storage accounts, index rules,
collect rules and backfills.

Most people never call these; `POST /v1/connections` creates the right records in one
step. They exist for scripts that manage many buckets, and for one-off loads:

    storage account + index rule + backfill    load the files of a bucket once

What runs live is a connection. An index rule without a connection is read only by a
backfill, and a collect rule is created and deleted with its connection, because its
cursor, its buffers and its receiver token belong to that connection.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from trailgrep.store.secrets import is_marker

from . import cloudstorage
from .catalog import require_source
from .checks import all_ok, storage_checks
from .discover import newest_note, read_newest
from .drafts import (ACCOUNT_FIELDS, check_account, check_index, duration_seconds,
                     secret_names, shown_config)
from .errors import ConnectionsError, bad, conflict, failed_checks, not_found
from .ingestrules import build_rule, check_choices, compile_checked
from .manager import account_view, ensure_index
from .preview import (DEFAULT_EVENTS, MAX_EVENTS, MAX_FILES, SAMPLE_KEY, MemoryStore,
                      preview_objects, samples_object)

_LISTS = {"storage_accounts": "GET /v1/storage-accounts lists them.",
          "index_rules": "GET /v1/index-rules lists them.",
          "collect_rules": "GET /v1/collect-rules lists them.",
          "backfills": "GET /v1/backfills lists them."}
_RULE_FIELDS = ("name", "source_type", "index", "storage_account_id", "prefix", "format",
                "compression", "key_regex", "transforms", "enabled")


def need(svc: Any, kind: str, ident: Any) -> Any:
    record = svc.store.find(kind, ident) if isinstance(ident, str) else None
    if record is None:
        raise not_found(kind[:-1].replace("_", " "), ident, _LISTS[kind])
    return record


def record_view(record: Any, hide: Any = ()) -> Dict[str, Any]:
    out = {"id": record.id, "created_at": record.created_at, "updated_at": record.updated_at,
           "version": record.version}
    out.update({name: value for name, value in record.body.items() if name not in hide})
    return out


def page(svc: Any, kind: str, show: Any, limit: int, cursor: Optional[str],
         filters: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """One page of a list: `{"items", "next", "total"}`. `total` counts every record
    the filters match, not only this page."""
    wanted = dict(filters or {})
    found = svc.store.list(kind, wanted, limit, cursor)
    return {"items": [show(record) for record in found.items], "next": found.next_cursor,
            "total": svc.store.count(kind, wanted)}


def _name(body: Mapping[str, Any], what: str) -> str:
    name = body.get("name")
    if not isinstance(name, str) or not name.strip() or name != name.strip() \
            or len(name) > 128:
        raise bad("Give the %s a `name` of 1 to 128 characters without a space at either "
                  "end." % (what,), field="name")
    return name


def _users(svc: Any, kind: str, field: str, ident: str) -> List[Any]:
    return svc.store.list_all(kind, {field: ident})


# -- storage accounts ------------------------------------------------------------------


def create_account(svc: Any, body: Any, actor: Any = None) -> Dict[str, Any]:
    """`POST /v1/storage-accounts`. With `"test": true` the account is checked first
    and is not saved when a check fails."""
    if not isinstance(body, dict):
        raise bad("Send a JSON object with `name`, `bucket`, `role_arn` and `external_id`.")
    name = _name(body, "storage account")
    account = check_account({field: body[field] for field in ACCOUNT_FIELDS
                             if body.get(field) is not None and not is_marker(body[field])})
    cloudstorage.need_store(svc.store, account)
    checks: List[Dict[str, Any]] = []
    if body.get("test") is True:
        checks = storage_checks(svc.clients, account, str(body.get("prefix") or ""))
        if not all_ok(checks):
            raise failed_checks("The storage account was not saved because a check failed. "
                                "Fix it and try again.", checks)
    if svc.store.get_by_unique("storage_accounts", name) is not None:
        raise conflict("A storage account named %s already exists. Choose another name."
                       % (name,), field="name")
    out = account_view(svc.store.create("storage_accounts", dict(account, name=name),
                                        actor=actor))
    out["checks"] = checks
    return out


def update_account(svc: Any, account_id: str, body: Any, actor: Any = None) -> Dict[str, Any]:
    """`PUT /v1/storage-accounts/{id}`: fields left out keep their value, and a secret
    sent back as its redacted marker is kept too."""
    record = need(svc, "storage_accounts", account_id)
    if not isinstance(body, dict):
        raise bad("Send a JSON object with the fields to change.")
    saved = svc.store.reveal("storage_accounts", record.id).body
    # An Azure account signs in with one secret: sending the other kind replaces it.
    account = check_account(cloudstorage.merge(saved, {
        field: body[field] for field in ACCOUNT_FIELDS
        if field in body and not is_marker(body[field])}))
    cloudstorage.need_store(svc.store, account)
    name = _name(body, "storage account") if body.get("name") is not None \
        else saved.get("name")
    changed = svc.store.update("storage_accounts", record.id, dict(account, name=name),
                               version=body.get("version"), actor=actor)
    for user in _users(svc, "connections", "storage_account_id", record.id):
        svc.worker.forget(user.id)
    return account_view(changed)


def test_account(svc: Any, account_id: str, body: Any = None) -> Dict[str, Any]:
    record = need(svc, "storage_accounts", account_id)
    account = check_account(svc.store.reveal("storage_accounts", record.id).body)
    prefix = str((body or {}).get("prefix") or "") if isinstance(body, dict) else ""
    checks = storage_checks(svc.clients, account, prefix)
    return {"ok": all_ok(checks), "checks": checks}


def delete_account(svc: Any, account_id: str, actor: Any = None) -> None:
    record = need(svc, "storage_accounts", account_id)
    rules = _users(svc, "index_rules", "storage_account_id", record.id)
    users = _users(svc, "connections", "storage_account_id", record.id)
    if rules or users:
        names = sorted(set(item.body.get("name") or item.id for item in users + rules))
        raise conflict("This storage account is still used by %s. Delete those first, then "
                       "delete the account." % (", ".join(names[:5]),), in_use=names[:20])
    svc.store.delete("storage_accounts", record.id, actor=actor)


# -- index rules -----------------------------------------------------------------------


def _rule_body(svc: Any, body: Mapping[str, Any], base: Optional[Mapping[str, Any]] = None
               ) -> Dict[str, Any]:
    merged: Dict[str, Any] = dict(base or {})
    for field in _RULE_FIELDS:
        if field in body:
            if body[field] is None:
                merged.pop(field, None)
            else:
                merged[field] = body[field]
    merged["name"] = _name(merged, "index rule")
    merged["source_type"] = require_source(merged.get("source_type")).id
    merged["index"] = check_index(merged.get("index"))
    if merged.get("storage_account_id") is not None:
        need(svc, "storage_accounts", merged["storage_account_id"])
    if merged.get("enabled") is not None and not isinstance(merged["enabled"], bool):
        raise bad("`enabled` must be true or false.", field="enabled")
    check_choices(merged)
    compile_checked(build_rule("draft", merged))
    return merged


def create_rule(svc: Any, body: Any, actor: Any = None) -> Dict[str, Any]:
    """`POST /v1/index-rules`: an index rule on its own. A backfill reads it; to read it
    live, create a connection instead."""
    if not isinstance(body, dict):
        raise bad("Send a JSON object with `name`, `source_type`, `index`, "
                  "`storage_account_id` and `prefix`.")
    merged = _rule_body(svc, body)
    if not merged.get("storage_account_id"):
        raise bad("An index rule needs `storage_account_id`: the bucket its files are in. "
                  "POST /v1/storage-accounts creates one.", field="storage_account_id")
    if svc.store.get_by_unique("index_rules", merged["name"]) is not None:
        raise conflict("An index rule named %s already exists. Choose another name."
                       % (merged["name"],), field="name")
    ensure_index(svc, merged["index"], None)
    with svc.store.transaction():
        if not svc.store.exists("indexes", merged["index"]):
            svc.store.create("indexes", {"name": merged["index"]}, actor=actor)
        record = svc.store.create("index_rules", merged, actor=actor)
    return record_view(record)


def update_rule(svc: Any, rule_id: str, body: Any, actor: Any = None) -> Dict[str, Any]:
    record = need(svc, "index_rules", rule_id)
    if not isinstance(body, dict):
        raise bad("Send a JSON object with the fields to change.")
    if body.get("index") is not None and body["index"] != record.body.get("index"):
        raise bad("`index` cannot be changed: events already indexed would stay behind. "
                  "Create a new index rule for the other index.", field="index")
    merged = _rule_body(svc, body, record.body)
    changed = svc.store.update("index_rules", record.id, merged,
                               version=body.get("version"), actor=actor)
    for user in _users(svc, "connections", "index_rule_id", record.id):
        svc.worker.forget(user.id)
    return record_view(changed)


def delete_rule(svc: Any, rule_id: str, actor: Any = None) -> None:
    record = need(svc, "index_rules", rule_id)
    users = _users(svc, "connections", "index_rule_id", record.id)
    if users:
        raise conflict("This index rule belongs to the connection %s. Delete the connection "
                       "with DELETE /v1/connections/%s instead."
                       % (users[0].body.get("name"), users[0].id), connection_id=users[0].id)
    old = _users(svc, "backfills", "index_rule_id", record.id)
    for item in old:
        svc.cancel_event(item.id).set()
    with svc.store.transaction():
        for item in old:
            svc.store.delete("backfills", item.id, actor=actor)
        svc.store.delete("index_rules", record.id, actor=actor)
    for item in old:
        svc.state.delete_backfill(item.id)


def preview_rule(svc: Any, body: Any) -> Dict[str, Any]:
    """`POST /v1/index-rules/preview`: how a rule, saved (`index_rule_id`) or drafted,
    would parse the newest objects under its prefix, or the `samples` in the body.
    `scanned` says how far the look for those objects went (`read_newest`)."""
    if not isinstance(body, dict):
        raise bad("Send a JSON object with `index_rule_id`, or with `source_type`, "
                  "`storage_account_id` and `prefix`.")
    base: Dict[str, Any] = {}
    if body.get("index_rule_id") is not None:
        base = dict(need(svc, "index_rules", body["index_rule_id"]).body)
    merged = dict(base)
    for field in _RULE_FIELDS:
        if body.get(field) is not None:
            merged[field] = body[field]
    merged.setdefault("name", "preview")
    merged.setdefault("index", "preview")
    require_source(merged.get("source_type"))
    limit = body.get("limit", DEFAULT_EVENTS)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_EVENTS:
        raise bad("`limit` must be a whole number from 1 to %d." % (MAX_EVENTS,), field="limit")
    samples = body.get("samples")
    if samples is not None:
        if not isinstance(samples, list) or not samples or any(
                not isinstance(item, (str, dict)) for item in samples):
            raise bad("`samples` must be a list of events: JSON objects, or text lines as "
                      "strings.", field="samples")
        if any(isinstance(item, dict) for item in samples):
            merged["format"] = "jsonl"
        merged.update(compression="none", key_regex=None, prefix="")
        plan = compile_checked(build_rule("preview", merged))
        store: Any = MemoryStore({SAMPLE_KEY: samples_object(samples)})
        infos = list(store.list(""))
        scanned = None
    else:
        check_choices(merged)
        plan = compile_checked(build_rule("preview", merged))
        try:
            if merged.get("storage_account_id"):
                account = svc.store.reveal(
                    "storage_accounts",
                    need(svc, "storage_accounts", merged["storage_account_id"]).id).body
                store = svc.clients.object_store(account)
            else:
                store = svc.clients.system_store()
            infos, scanned = read_newest(store, plan.rule.prefix, plan.matches,
                                         want=MAX_FILES)
        except ConnectionsError:
            raise
        except Exception as err:  # noqa: BLE001
            from .checks import storage_failure
            found = storage_failure(err, {}, plan.rule.prefix)
            raise failed_checks("Trailgrep could not read sample files. %s %s"
                                % (found["detail"], found["fix"] or ""), [found])
    out = preview_objects(store, infos, plan, limit)
    if scanned is not None:
        out["scanned"] = scanned
        note = newest_note(scanned, len(infos))
        if note:
            out["warnings"].append(note)
    out.update(source_type=merged["source_type"], format=plan.format,
               compression=plan.compression,
               transforms=plan.rule.steps or [{"type": "normalize"}])
    return out


# -- collect rules ---------------------------------------------------------------------


def collect_view(record: Any) -> Dict[str, Any]:
    """A collect rule for a reply: no token hash, and no secret of its config."""
    out = record_view(record, hide=("token_hash", "next_token_hash", "next_token_hint",
                                    "token", "config"))
    out["config"] = shown_config(record.body.get("config") or {})
    out["rotation_pending"] = bool(record.body.get("next_token_hash"))
    return out


def update_collect(svc: Any, rule_id: str, body: Any, actor: Any = None) -> Dict[str, Any]:
    """`PUT /v1/collect-rules/{id}`: the interval and the settings that are not secrets.
    Credentials change with `POST /v1/connections/{id}/rotate`."""
    record = need(svc, "collect_rules", rule_id)
    if not isinstance(body, dict):
        raise bad("Send a JSON object with `interval` or `config`.")
    config = body.get("config")
    if config is not None and not isinstance(config, dict):
        raise bad("`config` must be an object.", field="config")
    secret = [name for name in secret_names(record.body.get("source_type") or "",
                                            record.body.get("mode") or "", config or {})
              if (config or {}).get(name) is not None and not is_marker(config[name])]
    users = _users(svc, "connections", "collect_rule_id", record.id)
    if secret:
        raise bad("Credentials (%s) are changed with POST /v1/connections/%s/rotate, which "
                  "checks the new ones before the old ones are dropped."
                  % (", ".join(secret), users[0].id if users else "<id>"), field="config")
    if body.get("interval") is not None and duration_seconds(body["interval"], "interval") < 10:
        raise bad("`interval` must be at least 10 seconds.", field="interval")

    def change(collect: Dict[str, Any]) -> None:
        if body.get("interval") is not None:
            collect["interval"] = body["interval"]
        if config is not None:
            kept = dict(collect.get("config") or {})
            for name, value in config.items():
                if name in ("credentials", "secret_fields") or is_marker(value):
                    continue
                if value is None:
                    kept.pop(name, None)
                else:
                    kept[name] = value
            collect["config"] = kept
    changed = svc.store.mutate("collect_rules", record.id, change, actor=actor)
    for user in users:
        svc.worker.forget(user.id)
    return collect_view(changed)


def create_collect(svc: Any, body: Any, actor: Any = None) -> Dict[str, Any]:
    """`POST /v1/collect-rules`: a pull collector, a push receiver or a stream reader.

    A collect rule runs as part of a connection, so this creates the connection of the
    same name (and its index rule) with it, exactly as `POST /v1/connections` with
    `method` set to the rule's `mode` would. The reply is the collect rule, with
    `connection_id`, the `checks` that ran and, for a push receiver, its token (once).
    """
    from . import manager
    if not isinstance(body, dict):
        raise bad("Send a JSON object with `name`, `source_type`, `mode` (pull, push or "
                  "stream) and, for pull and stream, `config`.")
    mode = body.get("mode")
    if mode not in ("pull", "push", "stream"):
        raise bad("`mode` must be pull, push or stream.", field="mode")
    draft = {name: body[name] for name in (
        "name", "source_type", "config", "interval", "index", "retention_days",
        "expected_cadence", "credential_expires_at", "transforms", "skip_checks")
        if body.get(name) is not None}
    created = manager.create(svc, dict(draft, method=mode), actor)
    out = collect_view(need(svc, "collect_rules", created["collect_rule_id"]))
    out.update(connection_id=created["id"], index_rule_id=created["index_rule_id"],
               checks=created["checks"])
    if created.get("receiver"):
        out["receiver"] = created["receiver"]
    return out


def delete_collect(svc: Any, rule_id: str, actor: Any = None) -> None:
    """`DELETE /v1/collect-rules/{id}`: only a rule no connection uses. One that belongs
    to a connection goes when the connection is deleted, with its cursor and buffers."""
    record = need(svc, "collect_rules", rule_id)
    users = _users(svc, "connections", "collect_rule_id", record.id)
    if users:
        raise conflict("This collect rule belongs to the connection %s. Delete the "
                       "connection with DELETE /v1/connections/%s instead."
                       % (users[0].body.get("name"), users[0].id), connection_id=users[0].id)
    svc.store.delete("collect_rules", record.id, actor=actor)


__all__ = ["collect_view", "create_account", "create_collect", "create_rule",
           "delete_account", "delete_collect", "delete_rule", "need", "page",
           "preview_rule", "record_view", "test_account", "update_account",
           "update_collect", "update_rule"]
