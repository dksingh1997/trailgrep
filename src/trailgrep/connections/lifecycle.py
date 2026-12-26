"""Changing a saved connection: edit, pause, resume, rotate credentials, delete.

Rotation never leaves a connection without working credentials:

- pull, stream and S3: the new credentials are checked with the same checks as
  "Test connection" before they replace the old ones. A failing check changes nothing.
- push: a new token is made and both tokens are accepted until the first event
  arrives with the new one; then the old one stops working. `revoke_old: true` drops
  the old token at once, for a token that leaked.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Optional

from trailgrep.store.errors import DuplicateError
from trailgrep.store.secrets import is_marker

from . import cloudstorage
from . import monitor
from . import rejects as rejected
from .checks import all_ok, pull_checks, storage_checks, stream_checks
from .drafts import (ACCOUNT_FIELDS, check_account, join_config, read_draft, secret_names,
                     split_config)
from .errors import bad, conflict, failed_checks
from .ingestrules import build_rule, compile_checked
from .manager import get_record, new_token, token_digest, view
from .metering import rfc3339

_FIXED = ("source_type", "method", "index")
#: What to send to rotate the credential of a bucket connection, by storage type.
_WHAT_ROTATES = {
    "s3": "Send what changes: `role_arn` and `external_id` for a new role, or "
          "`access_key_id` and `secret_access_key` for a new key.",
    "gcs": "Send the new HMAC key: `access_key_id` and `secret_access_key`, as gcloud "
           "storage hmac create prints them.",
    "azure": "Send the new credential: `sas_token`, or `account_key`. Either one replaces "
             "the credential the storage account has now.",
}
_CLEARABLE = ("expected_cadence", "credential_expires_at")
_RULE_CLEARABLE = ("format", "compression", "key_regex", "transforms")


def update(svc: Any, connection_id: str, body: Any, actor: Any = None) -> Dict[str, Any]:
    """`PUT /v1/connections/{id}`: change the name, the expected cadence, the credential
    expiry, the prefix, the format choices, the transforms, the interval, whether the
    text of rejected records is kept (`keep_rejects`) and the settings that are not
    secrets. A field that is left out keeps its value; `null` clears the ones that can
    be empty."""
    store = svc.store
    record = get_record(svc, connection_id)
    if not isinstance(body, dict):
        raise bad("Send a JSON object with the fields to change, for example "
                  "{\"expected_cadence\": \"15m\"}.")
    old = record.body
    method = old.get("method")
    for name in _FIXED:
        if body.get(name) is not None and body[name] != old.get(name):
            raise bad("`%s` cannot be changed after a connection is created. Create a new "
                      "connection for the other %s." % (name, name.replace("_", " ")),
                      field=name)
    if body.get("retention_days") is not None \
            and body["retention_days"] != old.get("retention_days"):
        raise bad("Retention belongs to the index, which other connections may share. "
                  "Change it with PATCH /v1/indexes/%s." % (old.get("index"),),
                  field="retention_days")
    if body.get("status") is not None and body["status"] != (old.get("status") or "active"):
        raise bad("Use POST /v1/connections/%s/pause or /resume to change the status."
                  % (record.id,), field="status")
    if body.get("storage_account") is not None or any(
            body.get(name) is not None for name in ACCOUNT_FIELDS if name != "type"):
        raise bad("The storage account is changed with PUT /v1/storage-accounts/%s, and "
                  "its credentials with POST /v1/connections/%s/rotate."
                  % (old.get("storage_account_id"), record.id), field="storage_account")
    config = body.get("config")
    if isinstance(config, dict):
        secret = [name for name in secret_names(old.get("source_type") or "", method or "",
                                                config)
                  if config.get(name) is not None and not is_marker(config[name])]
        if secret:
            raise bad("Credentials (%s) are changed with POST /v1/connections/%s/rotate, "
                      "which checks the new ones before the old ones are dropped."
                      % (", ".join(secret), record.id), field="config")
    draft = read_draft(store, dict(body, connection_id=record.id))
    if draft.name != old.get("name") and draft.name is not None:
        other = store.get_by_unique("connections", draft.name)
        if other is not None and other.id != record.id:
            raise conflict("A connection named %s already exists. Choose another name."
                           % (draft.name,), field="name")
    rule = store.get("index_rules", old.get("index_rule_id") or "")
    rule_body = dict(rule.body, name=draft.name or rule.body.get("name"))
    if method == "s3":
        rule_body["prefix"] = draft.prefix
    for name in _RULE_CLEARABLE:
        if name in body and body[name] is None:
            rule_body.pop(name, None)
        elif name in draft.rule:
            rule_body[name] = draft.rule[name]
    compile_checked(build_rule(rule.id, rule_body))
    changes: Dict[str, Any] = {"name": draft.name}
    for name in _CLEARABLE:
        if name in body:
            changes[name] = getattr(draft, name) if body[name] is not None else None
    if method == "s3" and body.get("interval") is not None:
        changes["config"] = dict(old.get("config") or {}, interval=draft.interval)
    if "keep_rejects" in body:   # `null` is the default again: keep the text
        changes["keep_rejects"] = rejected.read_option(body) is not False
    try:
        with store.transaction():
            record = store.patch("connections", record.id, changes,
                                 version=body.get("version"), actor=actor)
            if rule_body != rule.body:
                store.update("index_rules", rule.id, rule_body, actor=actor)
            if old.get("collect_rule_id"):
                def change(collect: Dict[str, Any]) -> None:
                    collect["name"] = draft.name
                    collect["interval"] = draft.interval
                    if isinstance(config, dict):
                        kept = dict(collect.get("config") or {})
                        secret_fields = set(kept.get("secret_fields") or [])
                        for name, value in config.items():
                            if name in secret_fields or name in ("credentials",
                                                                 "secret_fields"):
                                continue
                            if value is None:
                                kept.pop(name, None)
                            elif not is_marker(value):
                                kept[name] = value
                        collect["config"] = kept
                store.mutate("collect_rules", old["collect_rule_id"], change, actor=actor)
    except DuplicateError:
        raise conflict("An index rule or collect rule is already named %s. Choose another "
                       "name for the connection." % (draft.name,), field="name")
    svc.worker.forget(record.id)
    if "keep_rejects" in body or "transforms" in body:
        # What is already kept obeys the new setting and the new masks.
        rejected.settle(svc, record)
    return view(svc, record)


def set_status(svc: Any, connection_id: str, status: str, actor: Any = None
               ) -> Dict[str, Any]:
    """Pause or resume. Pausing stops collection and refuses pushed events; resuming
    continues from the saved position, so a pull, a queue or a listing catches up."""
    store = svc.store
    record = get_record(svc, connection_id)
    if (record.body.get("status") or "active") != status:
        active = status == "active"
        with store.transaction():
            record = store.patch("connections", record.id, {"status": status}, actor=actor)
            for kind, field in (("index_rules", "index_rule_id"),
                                ("collect_rules", "collect_rule_id")):
                ident = record.body.get(field)
                if ident and store.exists(kind, ident):
                    store.patch(kind, ident, {"enabled": active}, actor=actor)
        svc.worker.forget(record.id)
        if active:
            svc.state.update(record.id, next_run_at=None, next_poll_at=None,
                             next_list_at=None)
        monitor.check_one(svc, record, svc.now())  # a paused source is not "quiet"
    return view(svc, record)


def _rotate_push(svc: Any, record: Any, body: Mapping[str, Any], actor: Any
                 ) -> Dict[str, Any]:
    token = new_token()

    def change(collect: Dict[str, Any]) -> None:
        if body.get("revoke_old") is True or not collect.get("token_hash"):
            collect.update(token_hash=token_digest(token), token_hint=token[-4:])
            collect.pop("next_token_hash", None)
            collect.pop("next_token_hint", None)
        else:
            collect.update(next_token_hash=token_digest(token), next_token_hint=token[-4:])
    with svc.store.transaction():
        svc.store.mutate("collect_rules", record.body["collect_rule_id"], change, actor=actor)
        record = svc.store.patch("connections", record.id,
                                 {"credential_rotated_at": rfc3339(svc.now())}, actor=actor)
    out = view(svc, record, token=token)
    out.update(rotated=True, secret=token)  # `secret`: the new token, under a second name
    out["checks"] = []
    out["rotation"] = (
        "The old token was revoked. Only the new token works." if body.get("revoke_old") is True
        else "Both tokens work until the first event arrives with the new one; then the "
             "old one stops working. Send \"revoke_old\": true to drop the old one now.")
    return out


def rotate(svc: Any, connection_id: str, body: Any, actor: Any = None) -> Dict[str, Any]:
    """`POST /v1/connections/{id}/rotate`: replace the credentials. See the module text
    for how each kind of connection is kept working throughout."""
    store = svc.store
    record = get_record(svc, connection_id)
    if body is None:
        body = {}
    if not isinstance(body, dict):
        raise bad("Send a JSON object with the new credentials.")
    old = record.body
    method = old.get("method")
    if method == "push":
        return _rotate_push(svc, record, body, actor)
    draft = read_draft(store, {"connection_id": record.id})
    checks: List[Dict[str, Any]]
    if method == "s3":
        given = dict(body.get("storage_account") or {}) \
            if isinstance(body.get("storage_account"), dict) else {}
        for name in ACCOUNT_FIELDS:
            if name != "type" and body.get(name) is not None:
                given.setdefault(name, body[name])
        given = {name: value for name, value in given.items()
                 if name in ACCOUNT_FIELDS and value is not None and not is_marker(value)}
        if not given:
            raise bad(_WHAT_ROTATES.get((draft.account or {}).get("type"), _WHAT_ROTATES["s3"]),
                      field="storage_account")
        # For Azure, a new `sas_token` replaces an `account_key` and the other way round.
        account = check_account(cloudstorage.merge(draft.account or {}, given))
        cloudstorage.need_store(store, account)
        checks = storage_checks(svc.clients, account, draft.prefix, draft.source,
                                draft.rule.get("key_regex"))
    else:
        given = body.get("config")
        if not isinstance(given, dict) or not any(
                value is not None and not is_marker(value) for value in given.values()):
            raise bad("Send the new credentials in `config`, with the field names GET "
                      "/v1/sources lists for %s." % (old.get("source_type"),), field="config")
        flat = dict(draft.config)
        flat.update({name: value for name, value in given.items()
                     if value is not None and not is_marker(value)})
        checks = pull_checks(svc.clients, draft.source_type, dict(flat)) \
            if method == "pull" else stream_checks(svc.clients, dict(flat))
    if not all_ok(checks):
        raise failed_checks(
            "The new credentials were not saved because a check failed. The connection "
            "still uses the old ones. Fix the credentials and rotate again.", checks)
    expires = body.get("credential_expires_at")
    if expires is not None:
        read_draft(store, {"connection_id": record.id, "credential_expires_at": expires})
    elif method == "s3":
        expires = cloudstorage.sas_expiry(account)  # a SAS token says when it ends
    with store.transaction():
        if method == "s3":
            saved = store.reveal("storage_accounts", old["storage_account_id"]).body
            changes = {name: value for name, value in account.items()
                       if saved.get(name) != value}
            changes.update(cloudstorage.cleared(saved, account, ACCOUNT_FIELDS))
            store.patch("storage_accounts", old["storage_account_id"], changes, actor=actor)
        else:
            def change(collect: Dict[str, Any]) -> None:
                collect["config"] = split_config(draft.source_type, method, flat)
            store.mutate("collect_rules", old["collect_rule_id"], change, actor=actor)
        # The old expiry belonged to the old credential.
        record = store.patch("connections", record.id,
                             {"credential_expires_at": expires,
                              "credential_rotated_at": rfc3339(svc.now())}, actor=actor)
    svc.worker.forget(record.id)
    svc.state.update(record.id, consecutive_errors=None, auth_failures=None, last_error=None,
                     next_run_at=None)
    monitor.check_one(svc, record, svc.now())
    out = view(svc, record)
    out["rotated"] = True
    out["checks"] = checks
    out["rotation"] = "The new credentials passed every check and replaced the old ones."
    return out


def delete(svc: Any, connection_id: str, body: Any, actor: Any = None) -> Dict[str, Any]:
    """`DELETE /v1/connections/{id}`: needs the connection's name in the body, as a
    confirmation. Without it, or with another name, the 400 carries `expected`: the exact
    body to send. Removes the connection with its index rule, its collect rule and its
    backfills. The events already indexed, the index and a storage account stay."""
    store = svc.store
    record = get_record(svc, connection_id)
    name = body.get("name") if isinstance(body, dict) else None
    expected = {"name": record.body.get("name")}
    send = json.dumps(expected)
    if not isinstance(name, str) or not name:
        raise bad("Nothing was deleted. Deleting a connection needs its name as a "
                  "confirmation: send DELETE /v1/connections/%s with the JSON body %s. "
                  "This guards against deleting the wrong one."
                  % (record.id, send), field="name", reason="confirmation_required",
                  expected=expected)
    if name != record.body.get("name"):
        raise bad("Nothing was deleted: the name %s is not this connection's name. Send "
                  "DELETE /v1/connections/%s with the JSON body %s (the name is "
                  "case-sensitive)." % (json.dumps(name), record.id, send),
                  field="name", reason="confirmation_mismatch", expected=expected)
    old = record.body
    rule_id = old.get("index_rule_id")
    removed = svc.store.list_all("backfills", {"index_rule_id": rule_id}) if rule_id else []
    for item in removed:
        svc.cancel_event(item.id).set()
    with store.transaction():
        store.delete("connections", record.id, actor=actor)
        for item in removed:
            store.delete("backfills", item.id, actor=actor)
        if rule_id and store.exists("index_rules", rule_id):
            store.delete("index_rules", rule_id, actor=actor)
        if old.get("collect_rule_id") and store.exists("collect_rules", old["collect_rule_id"]):
            store.delete("collect_rules", old["collect_rule_id"], actor=actor)
    svc.worker.forget(record.id)
    monitor.clear_all(svc, record, svc.now(), "The connection was deleted.")
    svc.state.delete(record.id)
    for item in removed:
        svc.state.delete_backfill(item.id)
    kept = {"index": old.get("index")}
    if old.get("storage_account_id"):
        kept["storage_account_id"] = old["storage_account_id"]
    return {"deleted": True, "id": record.id, "name": name, "kept": kept,
            "note": "The events already indexed stay in the index %s%s. Delete them with "
                    "DELETE /v1/indexes/%s if they should go too."
                    % (old.get("index"), " and the storage account stays for other "
                       "connections" if old.get("storage_account_id") else "",
                       old.get("index"))}


__all__ = ["delete", "rotate", "set_status", "update"]
