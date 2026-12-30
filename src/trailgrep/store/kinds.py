"""The registry of resource kinds the store holds.

Each kind is one SQLite table with the same columns. What differs per kind is listed in
its `KindSpec`: the id prefix, which body field must be unique, which fields are secrets,
which are private (hashes that no read call returns), which are volatile bookkeeping, and
the validation hooks.

A kind whose records are made from events says which of its fields an audit event may
carry (`audit_fields`). An alert holds sample events and text the rule made from them,
from whatever index they were in. The audit log is read with its own permission and by
people whose data scope hides some of those indexes, so the audit event of an alert
names it by its rule and its id, and carries what people did to it: never its title, its
group values, its summary fields or its sample events. A kind that people write and that
keeps copies of events in one place names that place (`audit_omit`): a case and the
events pinned to it.
"""

import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .errors import UnknownKindError

# Key names that mark a secret when they appear below a kind's `secret_scan` prefixes.
# The name is first put in snake_case, so `clientSecret` and `client-secret` also match.
SECRET_KEY_RE = re.compile(
    r"^(.*_)?(secrets?|secret_key|secret_access_key|skey|password|passwd|passphrase|pass"
    r"|token|api_?key|app_?key|private_?key|credentials?|webhook_url|routing_key"
    r"|hmac_key|signing_key|service_account(_json|_key)?|push_key|deploy_key"
    r"|authorization|bearer)\Z")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def is_secret_key(name: str) -> bool:
    """True when a config key name looks like it holds a secret."""
    snake = _CAMEL.sub("_", name.strip()).replace("-", "_").lower()
    return SECRET_KEY_RE.match(snake) is not None


Validator = Callable[[Dict[str, Any], "ValidationContext"], None]


class ValidationContext:
    """What a validation hook may look at besides the body itself."""

    def __init__(self, store: Any, kind: str, record_id: Optional[str],
                 old: Optional[Dict[str, Any]], op: str):
        self.store = store
        self.kind = kind
        self.id = record_id
        self.old = old  # the stored body on update or delete, None on create
        self.op = op  # "create", "update" or "delete"

    def exists(self, kind: str, record_id: str) -> bool:
        return self.store.exists(kind, record_id)


class KindSpec:
    """Static description of one resource kind."""

    def __init__(self, name: str, prefix: str, singular: str,
                 unique: Optional[str] = None, fold_unique: bool = False,
                 id_from: Optional[str] = None, client_ids: bool = False,
                 secrets: Sequence[str] = (), secret_scan: Sequence[str] = (),
                 private: Sequence[str] = (), volatile: Sequence[str] = (),
                 indexed: Sequence[str] = (), audit: bool = True,
                 label: Optional[str] = None,
                 id_fn: Optional[Callable[[Dict[str, Any]], Optional[str]]] = None,
                 audit_fields: Optional[Sequence[str]] = None,
                 audit_omit: Sequence[str] = ()):
        self.name = name
        self.table = name
        self.prefix = prefix
        self.singular = singular
        self.unique = unique  # body field whose value must be unique within the kind
        self.fold_unique = fold_unique  # compare the unique value case-insensitively
        self.id_from = id_from  # body field that is also the record id (roles, settings)
        self.id_fn = id_fn  # computes the record id from the body (entities)
        self.client_ids = client_ids or id_from is not None or id_fn is not None
        self.secrets = tuple(secrets)
        self.secret_scan = tuple(secret_scan)
        self.private = tuple(private)
        self.volatile = tuple(volatile)
        self.indexed = tuple(indexed)
        self.audit = audit
        self.label = label or unique or id_from  # field shown as the name in audit events
        # The body fields an audit event carries in `before` and `after`; None: the body.
        self.audit_fields = None if audit_fields is None else tuple(audit_fields)
        self.audit_omit = tuple(audit_omit)  # body fields that hold copies of events
        self.validators = []  # type: List[Validator]
        self.guards = []  # type: List[Validator]

    def audit_body(self, body: Any) -> Any:
        """A record's body as an audit event carries it: all of it, or for a kind with
        `audit_fields` only those fields, or without the fields of `audit_omit`. A field
        that `audit_fields` does not list is left out, so a field added to such a kind
        later stays out of the audit log until it is listed."""
        if not isinstance(body, dict):
            return body
        if self.audit_fields is not None:
            return {name: body[name] for name in self.audit_fields if name in body}
        if self.audit_omit:
            return {name: value for name, value in body.items()
                    if name not in self.audit_omit}
        return body

    def private_paths(self) -> List[Tuple[str, ...]]:
        return [tuple(path.split(".")) for path in self.private]

    def volatile_paths(self) -> List[Tuple[str, ...]]:
        return [tuple(path.split(".")) for path in self.volatile]


KINDS = {}  # type: Dict[str, KindSpec]

# Other spellings callers may use: API path segments and singular names.
ALIASES = {
    "storage-accounts": "storage_accounts", "index-rules": "index_rules",
    "collect-rules": "collect_rules", "lookup-tables": "lookup_tables",
    "saved-queries": "saved_queries", "api-keys": "api_keys",
    "detection_rules": "rules", "detection-rules": "rules",
    "git-sync-configs": "git_sync_configs", "git_sync": "git_sync_configs",
    "sso-connections": "sso_connections", "scim-tokens": "scim_tokens",
    "query-jobs": "query_jobs", "rule-exceptions": "rule_exceptions",
    "exceptions": "rule_exceptions", "rule-packs": "rule_packs",
    "playbook-runs": "playbook_runs", "entity_notes": "entities",
    "agent-runs": "agent_runs",
}


def register(spec: KindSpec) -> KindSpec:
    KINDS[spec.name] = spec
    ALIASES.setdefault(spec.singular, spec.name)
    return spec


def kind_spec(kind: str) -> KindSpec:
    spec = KINDS.get(kind) or KINDS.get(ALIASES.get(kind, ""))
    if spec is None:
        raise UnknownKindError("unknown resource kind %r; known kinds: %s"
                               % (kind, ", ".join(sorted(KINDS))))
    return spec


def kind_names() -> List[str]:
    return sorted(KINDS)


# --- Collect -------------------------------------------------------------------------
register(KindSpec("sources", "src", "source", unique="name", secret_scan=("config",)))
register(KindSpec("storage_accounts", "sa", "storage_account", unique="name",
                  secrets=("secret_access_key", "session_token", "account_key", "sas_token"),
                  secret_scan=("config", "credentials")))
register(KindSpec("indexes", "idx", "index", id_from="name"))
register(KindSpec("index_rules", "ir", "index_rule", unique="name",
                  indexed=("storage_account_id",)))
register(KindSpec("collect_rules", "cr", "collect_rule", unique="name",
                  secrets=("token",), secret_scan=("config", "credentials")))
register(KindSpec("backfills", "bf", "backfill", indexed=("index_rule_id", "status")))
register(KindSpec("connections", "con", "connection", unique="name",
                  secrets=("token",), secret_scan=("config", "credentials")))

# --- Detections ----------------------------------------------------------------------
register(KindSpec("rules", "rule", "rule", id_from="id", label="name",
                  indexed=("status",)))
# What an audit event says of an alert: which rule raised it and what people did to it.
# Everything else in an alert is made from events (title, group, summary fields, sample
# events, where they came from, how many there were) or is free text about them (notes).
ALERT_AUDIT_FIELDS = (
    "rule_id", "rule_name", "severity", "status", "assignee", "resolution", "case_id",
    "detection_id", "created_at", "updated_at", "acknowledged_at", "acknowledged_by",
    "closed_at", "closed_by", "resolved_at", "resolved_by", "reopened_at", "reopened_by",
    "reopened_count")
# `time` is indexed: lists and counts by time, the per-rule counts of the last days and
# the suggestions of a case ask for a range of it.
register(KindSpec("alerts", "alr", "alert", indexed=("status", "rule_id", "severity", "time"),
                  label="rule_name", audit_fields=ALERT_AUDIT_FIELDS))
register(KindSpec(
    "sinks", "snk", "sink", unique="name",
    secrets=("config.webhook_url", "config.routing_key", "config.hmac_secret",
             "config.headers.*", "config.api_token", "config.password",
             "config.smtp_password"),
    secret_scan=("config",)))
register(KindSpec("detections", "d", "detection", audit=False,
                  indexed=("rule_id",), client_ids=True))
register(KindSpec("deliveries", "dlv", "delivery", audit=False, indexed=("alert_id",)))
register(KindSpec("rule_exceptions", "exc", "rule_exception", indexed=("rule_id",),
                  label="rule_id"))
register(KindSpec("rule_packs", "pack", "rule_pack", id_from="id"))

# --- Triage and response ---------------------------------------------------------------


def _entity_id(body: Dict[str, Any]) -> Optional[str]:
    kind, value = body.get("kind"), body.get("value")
    if isinstance(kind, str) and isinstance(value, str) and kind and value:
        return "%s:%s" % (kind, value)
    return None


# A case is written by people; its pins keep whole events. The audit log says that a
# pin was added or removed (`changed`), not what the event holds.
register(KindSpec("cases", "case", "case", indexed=("status", "owner"), label="title",
                  audit_omit=("pins",)))
register(KindSpec("entities", "ent", "entity", id_fn=_entity_id, indexed=("kind",),
                  label="value"))
register(KindSpec("playbooks", "pb", "playbook", unique="name", secret_scan=("steps",)))
register(KindSpec("playbook_runs", "run", "playbook_run",
                  indexed=("playbook_id", "status"), label="playbook_id"))

# --- Library -------------------------------------------------------------------------
register(KindSpec("lookup_tables", "lkp", "lookup_table", unique="name"))
register(KindSpec("saved_queries", "sq", "saved_query", label="name"))
register(KindSpec("dashboards", "dash", "dashboard", label="name"))
register(KindSpec("reports", "rep", "report", unique="name", secret_scan=("delivery",)))
register(KindSpec("query_jobs", "job", "query_job", audit=False))
register(KindSpec("agent_runs", "arun", "agent_run", audit=False,
                  indexed=("kind", "owner", "target"), label="kind"))

# --- Administration ------------------------------------------------------------------
register(KindSpec("api_keys", "key", "api_key", unique="key_hash", private=("key_hash",),
                  volatile=("last_used_at", "last_used_ip"), indexed=("user_id",),
                  label="name"))
register(KindSpec("roles", "role", "role", id_from="name"))
register(KindSpec("users", "usr", "user", unique="username", fold_unique=True,
                  private=("password_hash", "auth_state"),
                  volatile=("auth_state", "last_login_at"),
                  indexed=("external_id", "sso.subject")))
register(KindSpec("groups", "grp", "group", unique="name", indexed=("external_id",)))
register(KindSpec("sessions", "ses", "session", unique="token_hash",
                  private=("token_hash",), volatile=("last_seen_at",),
                  indexed=("user_id",), label="user_id"))
register(KindSpec("settings", "set", "setting", id_from="name", secret_scan=("value",)))
register(KindSpec("git_sync_configs", "git", "git_sync_config", unique="name",
                  secrets=("token", "push_key", "webhook_secret", "deploy_key"),
                  secret_scan=("config",)))
register(KindSpec("sso_connections", "sso", "sso_connection", unique="name",
                  secrets=("client_secret",)))
register(KindSpec("sso_logins", "ssl", "sso_login", unique="state", audit=False,
                  private=("code_verifier", "nonce")))
register(KindSpec("scim_tokens", "scim", "scim_token", unique="token_hash",
                  private=("token_hash",), volatile=("last_used_at",), label="name"))
