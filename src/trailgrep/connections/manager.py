"""Connections: create, read, list, change, pause, resume, rotate credentials, delete.

A connection is the one thing a person sees; behind it are the records the pipeline
runs on, created and removed together with it:

    s3              storage account (may be shared) + index rule
    pull, stream    collect rule (its secrets under `config.credentials`) + index rule
    push            collect rule (holds only the hash of the receiver token) + index rule

Secrets go to the store's secret fields and are never part of a reply. The one
exception is the receiver token of a push connection, which exists in a reply exactly
once: when it is made (create) or replaced (rotate).
"""

from __future__ import annotations

import hashlib
import secrets as random_secrets
import time
from typing import Any, Dict, List, Mapping, Optional

from trailgrep.sources import get_source
from trailgrep.store.errors import DuplicateError
from trailgrep.store.secrets import REDACTED, is_marker

from . import backfill as backfills
from . import cloudstorage
from . import monitor
from . import rejects as rejected
from .catalog import (_rule_types, default_rules_dir, method_details, rule_count,
                      types_in_query, vendor_of)
from .checks import all_ok
from .drafts import (ACCOUNT_FIELDS, ACCOUNT_SECRETS, Draft, read_draft, secret_names,
                     shown_config, split_config)
from .errors import ConnectionsError, bad, conflict, failed_checks, not_found
from .ingestrules import (BUFFER_COMPRESSION, BUFFER_FORMAT, BUFFER_KEY_REGEX, build_rule,
                          collect_prefix, compile_checked)
from .senders import sender_settings
from .workbench import run_checks

TOKEN_PREFIX = "trailgrep_push_"
#: The longest name a storage account gets that is named after its bucket, container
#: or folder. A name holds 128 characters; " (12)" may follow when it is taken.
ACCOUNT_NAME_LENGTH = 120


def new_token() -> str:
    """A receiver token: 256 random bits behind a prefix secret scanners can match."""
    return TOKEN_PREFIX + random_secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_record(svc: Any, connection_id: Any) -> Any:
    record = svc.store.find("connections", connection_id) \
        if isinstance(connection_id, str) else None
    if record is None:
        raise not_found("connection", connection_id, "GET /v1/connections lists them.")
    return record


def account_view(record: Any) -> Dict[str, Any]:
    """A storage account for a reply. Its secret fields are the store's markers."""
    out = {"id": record.id, "created_at": record.created_at, "updated_at": record.updated_at,
           "version": record.version}
    out.update(record.body)
    for name in ACCOUNT_SECRETS:
        # The store hides these. Should a store ever hand one back readable, it still
        # does not leave in a reply.
        if out.get(name) is not None and not is_marker(out[name]):
            out[name] = REDACTED
    return out


def receiver_view(svc: Any, collect: Any, token: Optional[str] = None) -> Dict[str, Any]:
    """The endpoint of a push connection and ready-to-paste sender settings. `token` is
    given only right after it was made; otherwise the snippets carry a placeholder."""
    out = sender_settings(svc.app.config.get("public_url"), collect.id, token)
    out.update(id=collect.id, token_hint=collect.body.get("token_hint"),
               rotation_pending=bool(collect.body.get("next_token_hash")))
    if token is not None:
        out["token"] = token
        out["token_note"] = ("This token is shown once. Store it in the sender now; "
                             "Trailgrep keeps only its hash.")
    return out


def _credential(svc: Any, record: Any, account: Any) -> Dict[str, Any]:
    """What kind of credential a connection uses and when it changes; never its value."""
    body = record.body
    method = body.get("method")
    if method == "s3":
        settings = account.body if account is not None else {}
        kind = ("folder" if settings.get("type") == "local" else
                "role" if settings.get("role_arn") else
                "access_key" if settings.get("access_key_id") else "server_role")
        # Google Cloud Storage and Azure: hmac_key, account_key or sas_token.
        kind = cloudstorage.credential_kind(settings) or kind
    else:
        kind = {"push": "push_token", "pull": "api_credentials"}.get(method, "stream")
    return {"kind": kind, "expires_at": body.get("credential_expires_at"),
            "last_rotated_at": body.get("credential_rotated_at")}


class _ReadOnce(object):
    """The metadata store for one request: a whole collection is read at most once.
    `pack_offers` reads the stored rules and packs every time it is called."""

    def __init__(self, store: Any) -> None:
        self._store = store
        self._lists: Dict[str, Any] = {}

    def list_all(self, kind: str, *args: Any, **kwargs: Any) -> Any:
        if args or kwargs:
            return self._store.list_all(kind, *args, **kwargs)
        if kind not in self._lists:
            self._lists[kind] = list(self._store.list_all(kind))
        return self._lists[kind]

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)


class RuleCards(object):
    """The `rules` part of a connection view, worked out once per source type.

    A list of connections asks for the same few source types over and over, and the
    answer costs a pass over every shipped and every loaded rule. One of these is made
    per request and shared by the views of that request, so a page of fifty connections
    of five source types costs five answers and one read of the stored rules.
    """

    def __init__(self, svc: Any, named_types: Any = None) -> None:
        self.svc = svc
        self.named_types = named_types
        self.store = _ReadOnce(svc.store)
        self.cards: Dict[str, Dict[str, Any]] = {}
        self._loaded: Any = None

    def loaded(self) -> Any:
        """The source types each active loaded rule names, read from the detect service
        once for all cards; None without that service."""
        if self._loaded is None:
            listing = getattr(self.svc.app.services.get("detect"), "rules", None)
            self._loaded = ([types_in_query(getattr(rule, "query", ""))
                             for rule in listing()
                             if getattr(rule, "status", None) == "active"],) \
                if callable(listing) else (None,)
        return self._loaded[0]

    def get(self, source_type: str) -> Dict[str, Any]:
        card = self.cards.get(source_type)
        if card is None:
            card = self.cards[source_type] = self._card(source_type)
        # Each view gets its own object; the offers inside are shared and not changed.
        return dict(card)

    def _card(self, source_type: str) -> Dict[str, Any]:
        svc = self.svc
        out: Dict[str, Any] = {
            "available": rule_count(source_type, svc.rules_dir, self.named_types),
            "active": None}
        try:
            named = self.loaded()
            if named is not None:
                out["active"] = rule_count(source_type, None, named)
        except Exception:  # noqa: BLE001 - a count on a card must not fail the page
            out["active"] = None
        # The rule packs written for this source, the one with the most rules first,
        # each with the call that turns it on. `pack_id` names the first; the web
        # reads it.
        out["pack_id"], out["packs"] = None, []
        if source_type:
            try:
                from trailgrep.detect.offers import pack_offers  # imported where it is called
                root = svc.rules_dir or (getattr(svc.app, "config", None) or {}).get("rules_dir")
                out["packs"] = pack_offers(self.store, [source_type], root)
                out["pack_id"] = out["packs"][0]["pack_id"] if out["packs"] else None
            except Exception:  # noqa: BLE001 - an offer on a card must not fail the page
                out["pack_id"], out["packs"] = None, []
        return out


def _rules(svc: Any, source_type: str, named_types: Any,
           cards: Optional[RuleCards] = None) -> Dict[str, Any]:
    """Shipped rules for the source type, how many of the loaded rules are active (None
    when the detect service is not there to ask), and the rule packs on offer. `cards`
    is shared by the views of one request; a single view makes its own."""
    return (cards or RuleCards(svc, named_types)).get(source_type)


def view(svc: Any, record: Any, token: Optional[str] = None,
         now: Optional[float] = None, named_types: Any = None,
         cards: Optional[RuleCards] = None,
         reject_summaries: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """A connection as the API shows it.

    `status` and `reason` are its health (`healthy`, `delayed`, `quiet`, `failing`,
    `paused`, `waiting`); `state` is what a person set (`active` or `paused`).
    `method` and `kind` are the same value under both names clients use.
    `rejects` sums up the records it could not use (`rejects.summaries`); a list
    reads that once for all its connections and passes it as `reject_summaries`.
    """
    store, body = svc.store, record.body
    method = body.get("method")
    source = get_source(body.get("source_type") or "")
    found = monitor.evaluate(svc, record, now)
    out: Dict[str, Any] = {
        "id": record.id, "name": body.get("name"), "source_type": body.get("source_type"),
        "source_name": source.title if source is not None else None,
        "vendor": vendor_of(body.get("source_type") or ""),
        "method": method, "kind": method,
        "status": found["status"], "reason": found["reason"],
        "state": body.get("status") or "active",
        "index": body.get("index"), "retention_days": body.get("retention_days"),
        "expected_cadence": body.get("expected_cadence"),
        "credential_expires_at": body.get("credential_expires_at"),
        "storage_account_id": body.get("storage_account_id"),
        "index_rule_id": body.get("index_rule_id"),
        "collect_rule_id": body.get("collect_rule_id"),
        "created_at": record.created_at, "updated_at": record.updated_at,
        "created_by": record.created_by, "version": record.version,
        "last_event_at": found["last_event_at"], "events_24h": found["events_24h"],
        "gb_24h": round(found["bytes_24h"] / 1e9, 6),
        "expected_cadence_seconds": found["expected_cadence_seconds"],
    }
    rule = store.find("index_rules", body.get("index_rule_id") or "")
    if rule is not None:
        out["transforms"] = rule.body.get("transforms") or []
        if method == "s3":
            for name in ("prefix", "format", "compression", "key_regex"):
                out[name] = rule.body.get(name)
    account = None
    if method == "s3":
        account = store.find("storage_accounts", body.get("storage_account_id") or "")
        out["storage_account"] = account_view(account) if account is not None else None
    else:
        collect = store.find("collect_rules", body.get("collect_rule_id") or "")
        if collect is not None:
            out["interval"] = collect.body.get("interval")
            if method == "push":
                out["receiver"] = receiver_view(svc, collect, token)
            else:
                out["config"] = shown_config(collect.body.get("config") or {})
    backfilled = store.list_all("backfills", {"index_rule_id": rule.id}) \
        if rule is not None else []
    newest = max(backfilled, key=lambda item: item.created_at) if backfilled else None
    # With the line a reader needs after a backfill: its events raised no alerts, and
    # how to check that past data against the rules.
    out["backfill"] = backfills.guidance(svc, newest) if newest is not None else None
    out["credential"] = _credential(svc, record, account)
    out["rules"] = _rules(svc, body.get("source_type") or "", named_types, cards)
    out["waiting_for_first_event"] = found["waiting_for_first_event"]
    out["managed_by"] = (body.get("config") or {}).get("managed_by") or "api"
    out["health"] = monitor.summary(found)
    out["keep_rejects"] = rejected.keeps_text(body)
    if reject_summaries is None:
        reject_summaries = rejected.summaries(svc, [record.id], now)
    out["rejects"] = reject_summaries.get(record.id) or rejected.empty_summary()
    return out


def _rule_body(draft: Draft, collect_rule_id: Optional[str],
               account_id: Optional[str]) -> Dict[str, Any]:
    body: Dict[str, Any] = {"name": draft.name, "source_type": draft.source_type,
                            "index": draft.index, "enabled": True}
    if draft.rule.get("transforms"):
        body["transforms"] = draft.rule["transforms"]
    if draft.method == "s3":
        body["prefix"] = draft.prefix
        if account_id:
            body["storage_account_id"] = account_id
        for name in ("format", "compression", "key_regex"):
            if draft.rule.get(name) is not None:
                body[name] = draft.rule[name]
    else:
        body.update(prefix=collect_prefix(collect_rule_id or "draft"), format=BUFFER_FORMAT,
                    compression=BUFFER_COMPRESSION, key_regex=BUFFER_KEY_REGEX)
    return body


def _same_account(saved: Mapping[str, Any], wanted: Mapping[str, Any]) -> bool:
    if any(wanted.get(name) for name in ACCOUNT_SECRETS):
        return False
    return all(saved.get(name) == wanted.get(name) for name in ACCOUNT_FIELDS
               if name not in ACCOUNT_SECRETS and (saved.get(name) or wanted.get(name)))


def _save_account(svc: Any, draft: Draft, actor: Any) -> str:
    """The id of the storage account a new S3 connection uses: the one it named (with
    any changes it sent), an existing one that is the same, or a new one."""
    store, account = svc.store, dict(draft.account or {})
    if draft.storage_account_id:
        saved = store.reveal("storage_accounts", draft.storage_account_id).body
        changes = {name: value for name, value in account.items()
                   if saved.get(name) != value}
        # An Azure account that changed from a key to a SAS token drops the key.
        changes.update(cloudstorage.cleared(saved, account, ACCOUNT_FIELDS))
        if changes:
            store.patch("storage_accounts", draft.storage_account_id, changes, actor=actor)
        return draft.storage_account_id
    for other in store.list_all("storage_accounts", {"type": account.get("type")}):
        if _same_account(other.body, account):
            return other.id
    base = draft.account_name
    if not base:
        # Named after what it is. A folder deep in a tree has a path longer than a
        # name may be (128 characters): the end of the path says which folder it is,
        # and there is room left for " (2)" when the name is taken.
        base = str(account.get("bucket") or account.get("container")
                   or account.get("path") or "storage")
        if len(base) > ACCOUNT_NAME_LENGTH:
            base = "..." + base[len(base) - ACCOUNT_NAME_LENGTH + 3:]
    name, number = base, 1
    while store.get_by_unique("storage_accounts", name) is not None:
        number += 1
        name = "%s (%d)" % (base, number)
    return store.create("storage_accounts", dict(account, name=name), actor=actor).id


def _profile_of(svc: Any, index: str) -> Optional[str]:
    """The profile of an index the engine already has, else None."""
    engine = svc.app.engine
    try:
        exists = getattr(engine, "index_exists", None)
        if exists is not None and not exists(index):
            return None
        if exists is None and index not in engine.list_indexes():
            return None
        return engine.index_caps(index).profile
    except Exception:  # noqa: BLE001 - a note only; creating the index reports real trouble
        return None


def ensure_index(svc: Any, index: str, retention_days: Optional[int],
                 profile: Optional[str] = None) -> None:
    """Make sure the engine has the index. Safe to repeat.

    profile: the index profile for an index that does not exist yet (`full`, `lean`,
        `compact` or `slim`); without one a new index is `lean`. An index keeps the
        profile it was made with.

    The period an index is made with is decided by `lifecycle.retention.create_index`,
    with the gate of the index held: a record of that name which is under legal hold
    gets an index without a period, and one whose period was set through the API gets
    that period, whatever `retention_days` says here.
    """
    from trailgrep.lifecycle import retention
    from trailgrep.queryapi.errors import QueryApiError
    from trailgrep.queryapi.indexes import NEW_INDEX_PROFILE
    try:
        retention.create_index(svc.app, index, retention_days, exist_ok=True,
                               profile=profile or NEW_INDEX_PROFILE)
    except QueryApiError as err:    # 503 `index_busy`: nothing was made
        raise ConnectionsError(err.message, err.code, err.status, index=index)
    except Exception as err:  # noqa: BLE001 - said in words; nothing was saved yet
        raise ConnectionsError(
            "The search engine could not create the index %s: %s. Check that the engine "
            "is running (GET /v1/status), then create the connection again."
            % (index, " ".join(str(err).split())[:300]), "engine_error", 502)


def _backfill_options(body: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    wanted = body.get("backfill")
    if wanted in (None, False):
        return None
    if wanted is True:
        return {}
    if isinstance(wanted, dict):
        return None if wanted.get("enabled") is False else dict(wanted)
    raise bad("`backfill` must be true, false, or an object with `since` and `until`.",
              field="backfill")


def create(svc: Any, body: Any, actor: Any = None) -> Dict[str, Any]:
    """`POST /v1/connections`: check the draft, then save everything behind the
    connection in one transaction. Returns the connection with its `checks`, and with
    the receiver token (push) and the backfill and its estimate (when asked for)."""
    store = svc.store
    draft = read_draft(store, body, create=True)
    if draft.connection_id:
        raise bad("`connection_id` names a saved connection and cannot be sent when "
                  "creating one. Change that connection with PUT /v1/connections/%s."
                  % (draft.connection_id,), field="connection_id")
    if store.get_by_unique("connections", draft.name) is not None:
        raise conflict("A connection named %s already exists. Choose another name, or "
                       "change that one with PUT /v1/connections/<id>." % (draft.name,),
                       field="name")
    if draft.method == "pull":
        detail = method_details(draft.source, "pull")
        if not detail["available"]:
            raise bad(detail["unavailable_reason"], field="method")
    start = body.get("start")
    if start not in (None, "newest", "now"):
        raise bad("`start` must be \"newest\" (read the newest file that is already "
                  "there, then everything new; the default) or \"now\" (only files that "
                  "arrive from now on). To read older files, add \"backfill\": "
                  "{\"last\": \"7d\"}.", field="start")
    keep_rejects = rejected.read_option(body)
    state = body.get("state")
    if state not in (None, "active", "paused"):
        raise bad("`state` must be \"active\" (the default) or \"paused\": a connection "
                  "that is created paused collects nothing until POST "
                  "/v1/connections/<id>/resume.", field="state")
    paused = state == "paused"
    options = _backfill_options(body)
    if options is not None and draft.method != "s3":
        raise bad("Only an S3 connection can backfill: it reads the files already in the "
                  "bucket. A %s connection starts from now." % (draft.method,),
                  field="backfill")
    compile_checked(build_rule("draft", _rule_body(draft, None, None)))
    checks: List[Dict[str, Any]] = []
    if body.get("skip_checks") is not True:
        checks = run_checks(svc, draft)
        if not all_ok(checks):
            raise failed_checks(
                "The connection was not created because a check failed. Fix it and try "
                "again, or send \"skip_checks\": true to save it as it is.", checks)
    notes: List[str] = []
    saved_index = store.find("indexes", draft.index)
    if saved_index is not None and draft.retention_days is not None \
            and saved_index.body.get("retention_days") != draft.retention_days:
        notes.append("The index %s already exists and keeps its own retention (%s). Change "
                     "it with PATCH /v1/indexes/%s."
                     % (draft.index, "%s days" % saved_index.body["retention_days"]
                        if saved_index.body.get("retention_days") else "no limit",
                        draft.index))
    if draft.profile is not None:
        has = _profile_of(svc, draft.index)
        if has is not None and has != draft.profile:
            notes.append("The index %s already exists with the profile %s and keeps it. To "
                         "use %s, choose a new index name."
                         % (draft.index, has, draft.profile))
    ensure_index(svc, draft.index, draft.retention_days, draft.profile)
    token: Optional[str] = None
    try:
        with store.transaction():
            account_id = _save_account(svc, draft, actor) if draft.method == "s3" else None
            collect_id = None
            if draft.method != "s3":
                collect: Dict[str, Any] = {
                    "name": draft.name, "source_type": draft.source_type,
                    "mode": draft.method, "enabled": not paused, "interval": draft.interval,
                    "index": draft.index,
                    "config": split_config(draft.source_type, draft.method, draft.config)}
                if draft.method == "push":
                    token = new_token()
                    collect.update(token_hash=token_digest(token), token_hint=token[-4:])
                collect_id = store.create("collect_rules", collect, actor=actor).id
            # A connection that is created paused is never active, not for a moment:
            # its rules are saved switched off, as pausing leaves them.
            rule = store.create("index_rules", dict(_rule_body(draft, collect_id, account_id),
                                                    enabled=not paused), actor=actor)
            if saved_index is None:
                index_body: Dict[str, Any] = {"name": draft.index}
                if draft.retention_days is not None:
                    index_body["retention_days"] = draft.retention_days
                store.create("indexes", index_body, actor=actor)
            connection: Dict[str, Any] = {
                "name": draft.name, "source_type": draft.source_type,
                "method": draft.method, "status": "paused" if paused else "active",
                "index": draft.index, "index_rule_id": rule.id, "config": {}}
            if draft.method == "s3" and body.get("interval") is not None:
                connection["config"]["interval"] = draft.interval
            if keep_rejects is False:   # never keep the text of a record it cannot use
                connection["keep_rejects"] = False
            for name, value in (("storage_account_id", account_id),
                                ("collect_rule_id", collect_id),
                                ("retention_days", draft.retention_days),
                                ("expected_cadence", draft.expected_cadence),
                                ("credential_expires_at", draft.credential_expires_at)):
                if value is not None:
                    connection[name] = value
            record = store.create("connections", connection, actor=actor)
    except DuplicateError:
        raise conflict("A storage account, index rule or collect rule is already named "
                       "%s. Choose another name for the connection." % (draft.name,),
                       field="name")
    # Objects are compared with the storage system's own timestamps: the real clock.
    # `warm_started` set here means: do not read the newest existing file on the first
    # run. A backfill reads it anyway, and `"start": "now"` asks for new files only.
    svc.state.update(record.id, live_since=time.time(), created_at=svc.now(),
                     warm_started=True if (draft.method != "s3" or options is not None
                                           or start == "now") else None)
    svc.worker.forget(record.id)
    out = view(svc, record, token=token)
    out["checks"] = checks
    out["first_event"] = _first_event(draft, record.id, options is not None, start)
    if paused:
        notes.append("The connection was created paused, so nothing is collected yet. "
                     "POST /v1/connections/%s/resume starts it." % (record.id,))
    out["backfill"] = None
    if options is not None:
        try:
            out["backfill"] = backfills.start(svc, rule.id, actor, options, record.id)
        except ConnectionsError as err:
            notes.append("The connection was created, but its backfill was not started. "
                         "%s Start it with POST /v1/backfills." % (err.message,))
    out["notes"] = notes
    return out


def _first_event(draft: Draft, connection_id: str, backfilling: bool,
                 start: Any) -> Dict[str, Any]:
    """What happens next, in the answer to creating a connection, so that nobody has
    to ask a second time when the first event will show: `seconds`, `text`, and for
    S3 the request that reads older files."""
    from . import guide
    found = dict(guide.first_event(draft.source, draft.method))
    watch = "GET /v1/connections/%s/health shows it arrive." % (connection_id,)
    if draft.method == "s3":
        if backfilling:
            found["text"] = ("The backfill in this answer reads the files that are already "
                             "there; they are searchable when its status is done. New "
                             "files are read as they arrive. " + watch)
        else:
            if start == "now":
                found["text"] = ("Only files that arrive from now on are read, so the "
                                 "first event comes with the next file the source "
                                 "delivers. " + watch)
            else:
                found["text"] += " " + watch
            found["read_older_files"] = {
                "method": "POST", "path": "/v1/backfills",
                "body": {"connection_id": connection_id, "last": "24h"},
                "note": "Reads the files of the last 24 hours. Use `since` and `until` "
                        "for an exact range; POST /v1/backfills/estimate with the same "
                        "body says how much that is before anything is read."}
    elif draft.method == "push":
        found["text"] = ("Within %d seconds of the first request the sender makes. "
                         "`receiver.senders.curl.text` in this answer is a ready command "
                         "that sends one test event; `receiver.token` is shown only this "
                         "once. %s" % (found.get("seconds") or 30, watch))
    else:
        found["text"] += " " + watch
    return found


HEALTH_STATUSES = ("healthy", "warning", "delayed", "quiet", "failing", "waiting")
NAMED_TYPES_SECONDS = 5.0   # how long a list of connections trusts its scan of the rules
#: rules folder -> (when it was scanned, the source types its rule files name)
_NAMED: Dict[str, Any] = {}


def _named_types(rules_dir: str) -> Any:
    """`_rule_types` for a list of connections. The scan asks the file system about
    every rule file (a thousand of them), so a list that is asked for again within a
    few seconds uses the scan it has. A single connection view always scans."""
    kept = _NAMED.get(rules_dir)
    moment = time.monotonic()
    if kept is not None and 0 <= moment - kept[0] < NAMED_TYPES_SECONDS:
        return kept[1]
    named = _rule_types(rules_dir)
    _NAMED[rules_dir] = (moment, named)
    return named


def list_views(svc: Any, limit: int = 50, cursor: Optional[str] = None,
               filters: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """`GET /v1/connections`. Filters: `source_type`, `method` (or `kind`), `state`
    (`active`, `paused`) and `status` (a health status). A health status other than
    `paused` is known only after looking at each connection, so that filter is applied
    to all of them and the result comes as one page."""
    wanted = dict(filters or {})
    stored: Dict[str, Any] = {}
    for name in ("source_type", "method"):
        if wanted.get(name):
            stored[name] = wanted[name]
    if wanted.get("kind"):
        stored["method"] = wanted["kind"]
    status = wanted.get("status")
    if wanted.get("state") or status in ("active", "paused"):
        stored["status"] = wanted.get("state") or status
    if status is not None and status not in HEALTH_STATUSES + ("active", "paused"):
        raise bad("`status` must be one of healthy, warning, delayed, quiet, failing, "
                  "waiting or paused.", field="status")
    now = svc.now()
    named = _named_types(svc.rules_dir or default_rules_dir())  # one scan for the page
    cards = RuleCards(svc, named)  # and one answer per source type, not per connection
    if status in HEALTH_STATUSES:
        records = list(svc.store.list_all("connections", stored))
        refused = rejected.summaries(svc, [record.id for record in records], now)
        items = [view(svc, record, now=now, named_types=named, cards=cards,
                      reject_summaries=refused)
                 for record in records]
        items = [item for item in items if item["status"] == status]
        return {"items": items, "next": None, "total": len(items)}
    page = svc.store.list("connections", stored, limit, cursor)
    # The rejected records of the whole page in one query, not one per connection.
    refused = rejected.summaries(svc, [record.id for record in page.items], now)
    return {"items": [view(svc, record, now=now, named_types=named, cards=cards,
                           reject_summaries=refused)
                      for record in page.items],
            "next": page.next_cursor, "total": svc.store.count("connections", stored)}


__all__ = ["account_view", "create", "ensure_index", "get_record", "list_views",
           "new_token", "receiver_view", "token_digest", "view"]
