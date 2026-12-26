"""Built-in validation hooks, one per resource kind.

A hook checks the shape of a body: required fields, types, allowed values and references
to other records. It raises `ValidationError` naming the field. Deeper checks belong to
the component that owns the resource (the detection engine parses rule queries, for
example); such a component adds its own hook with `add_validator(kind, hook)`.

Secret fields are never inspected beyond "is it present": by the time a hook runs, a
secret may be a reference or an already encrypted value.
"""

import re
from typing import Any, Callable, Dict, Iterable, Optional

from .errors import ValidationError
from .kinds import ValidationContext, kind_spec

Body = Dict[str, Any]

SEVERITIES = ("info", "low", "medium", "high", "critical")
RULE_STATUSES = ("active", "staging", "paused")
ALERT_STATUSES = ("open", "acknowledged", "closed")
ALERT_RESOLUTIONS = ("true_positive", "false_positive", "benign", "duplicate")
CASE_STATUSES = ("open", "in_progress", "resolved")
BACKFILL_STATUSES = ("pending", "scanning", "running", "done", "cancelled", "failed")
CONNECTION_METHODS = ("s3", "pull", "push", "stream")
CONNECTION_STATUSES = ("active", "paused")
RUN_STATUSES = ("pending_approval", "approved", "rejected", "running", "succeeded",
                "failed", "cancelled", "expired")
# Where a report's output may go. `sink` sends a summary through any notification sink.
REPORT_DELIVERY_TYPES = ("email", "objstore", "sink")
ENTITY_KINDS = ("user", "ip", "host", "access_key", "domain", "hash", "resource")
# Used only when `trailgrep.sinks` cannot be imported; that package is the authority on
# sink types and on what each one needs.
SINK_REQUIRED = {
    "slack": (), "pagerduty": ("routing_key",), "webhook": ("url",),
    "jira": ("base_url", "project", "email", "api_token"),
    "teams": ("webhook_url",), "email": ("smtp_host", "from", "to"),
}
MAX_LOOKUP_BYTES = 200 * 1024 * 1024
MAX_WINDOW_SECONDS = 30 * 86400

NAME = re.compile(r"^[^\s\x00-\x1f\x7f](?:[^\x00-\x1f\x7f]{0,126}[^\s\x00-\x1f\x7f])?\Z")
SLUG = re.compile(r"^[a-z0-9][a-z0-9:._-]{0,63}\Z")
RULE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,199}\Z")
INDEX = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,254}\Z")
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,127}\Z")
USERNAME = re.compile(r"^[^\s\x00-\x1f\x7f]{1,254}\Z")
HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_DURATION = re.compile(r"^(\d+)([smhd])\Z")
_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_INDEX_HINT = "start with a letter; letters, digits, _ . - only"


def add_validator(kind: str, hook: Callable[[Body, ValidationContext], None]) -> None:
    """Add a validation hook for a kind. Hooks run in the order they were added."""
    kind_spec(kind).validators.append(hook)


def add_guard(kind: str, hook: Callable[[Body, ValidationContext], None]) -> None:
    """Add a hook that sees the stored body before an update or delete and may refuse."""
    kind_spec(kind).guards.append(hook)


def fail(message: str, field: Optional[str] = None) -> None:
    raise ValidationError(message, field=field)


def _typed(value: Any, kind: Any) -> bool:
    if isinstance(value, bool) and kind is not bool:
        return False
    return isinstance(value, kind)


def need(body: Body, field: str, kind: Any = str) -> Any:
    value = body.get(field)
    if value is None or value == "" or value == [] or value == {}:
        fail("%s is required" % field, field)
    if not _typed(value, kind):
        fail("%s has the wrong type" % field, field)
    return value


def opt(body: Body, field: str, kind: Any) -> Any:
    value = body.get(field)
    if value is not None and not _typed(value, kind):
        fail("%s has the wrong type" % field, field)
    return value


def one_of(body: Body, field: str, choices: Iterable[str], required: bool = False) -> Any:
    options = tuple(choices)
    value = body.get(field)
    if value is None:
        if required:
            fail("%s is required; use one of: %s" % (field, ", ".join(options)), field)
        return None
    if not isinstance(value, str) or value not in options:
        fail("%s must be one of: %s" % (field, ", ".join(options)), field)
    return value


def name_of(body: Body, field: str = "name", pattern: Any = NAME,
            hint: str = "1 to 128 characters with no leading or trailing space") -> str:
    value = need(body, field)
    if not pattern.match(value):
        fail("%s is not valid: %s" % (field, hint), field)
    return value


def strings(body: Body, field: str) -> list:
    value = body.get(field)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        fail("%s must be a list of non-empty strings" % field, field)
    if len(set(value)) != len(value):
        fail("%s repeats a value" % field, field)
    return value


def objects(body: Body, field: str, required_keys: Iterable[str] = ()) -> list:
    """A list of JSON objects, each with the given non-empty keys."""
    value = body.get(field)
    if value is None:
        return []
    if not isinstance(value, list):
        fail("%s must be a list" % field, field)
    for number, item in enumerate(value):
        where = "%s.%d" % (field, number)
        if not isinstance(item, dict):
            fail("%s must be an object" % where, where)
        for key in required_keys:
            if item.get(key) in (None, ""):
                fail("%s.%s is required" % (where, key), "%s.%s" % (where, key))
    return value


def duration(body: Body, field: str) -> Optional[int]:
    value = body.get(field)
    if value is None:
        return None
    match = _DURATION.match(value) if isinstance(value, str) else None
    if not match or int(match.group(1)) == 0:
        fail("%s must be a duration such as 30s, 5m, 1h or 7d" % field, field)
    return int(match.group(1)) * _SECONDS[match.group(2)]


def url(body: Body, field: str, required: bool = False, https_only: bool = False) -> None:
    value = need(body, field) if required else opt(body, field, str)
    if value is None:
        return
    pattern = r"^https://[^\s/]+" if https_only else r"^https?://[^\s/]+"
    if not re.match(pattern, value):
        fail("%s must be an %s URL" % (field, "https" if https_only else "http or https"),
             field)


def refers(body: Body, field: str, kind: str, ctx: ValidationContext,
           required: bool = False) -> None:
    value = need(body, field) if required else opt(body, field, str)
    if value is not None and not ctx.exists(kind, value):
        fail("%s names a %s that does not exist: %s"
             % (field, kind_spec(kind).singular.replace("_", " "), value), field)


def index_name(body: Body, field: str = "index", required: bool = False) -> None:
    if required or body.get(field) is not None:
        name_of(body, field, INDEX, _INDEX_HINT)


# --- collect -----------------------------------------------------------------------

def _source(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    need(body, "type")
    opt(body, "enabled", bool)
    opt(body, "config", dict)


def _storage_account(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    kind = one_of(body, "type", ("s3", "gcs", "azure", "local"), required=True)
    if kind == "s3":
        need(body, "bucket")
        role = opt(body, "role_arn", str)
        if role is not None and not re.match(r"^arn:aws[a-z-]*:iam::\d{12}:role/.+", role):
            fail("role_arn must look like arn:aws:iam::111122223333:role/name", "role_arn")
    elif kind == "gcs":
        need(body, "bucket")
    elif kind == "azure":
        need(body, "account")
        need(body, "container")
    elif not need(body, "path").startswith("/"):
        fail("path must be absolute", "path")


def _index(body: Body, ctx: ValidationContext) -> None:
    index_name(body, "name", required=True)
    days = opt(body, "retention_days", int)
    if days is not None and days < 1:
        fail("retention_days must be at least 1", "retention_days")
    opt(body, "legal_hold", bool)


def _index_rule(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    need(body, "source_type")
    index_name(body, required=True)
    refers(body, "storage_account_id", "storage_accounts", ctx)
    opt(body, "prefix", str)
    opt(body, "enabled", bool)
    opt(body, "transforms", list)


def _collect_rule(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    need(body, "source_type")
    one_of(body, "mode", ("pull", "push", "stream"))
    opt(body, "config", dict)
    opt(body, "enabled", bool)
    duration(body, "interval")
    index_name(body)


def _backfill(body: Body, ctx: ValidationContext) -> None:
    refers(body, "index_rule_id", "index_rules", ctx, required=True)
    one_of(body, "status", BACKFILL_STATUSES)


def _connection(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    need(body, "source_type")
    one_of(body, "method", CONNECTION_METHODS, required=True)
    one_of(body, "status", CONNECTION_STATUSES)
    refers(body, "storage_account_id", "storage_accounts", ctx)
    refers(body, "index_rule_id", "index_rules", ctx)
    refers(body, "collect_rule_id", "collect_rules", ctx)
    index_name(body)
    opt(body, "config", dict)
    duration(body, "expected_cadence")
    days = opt(body, "retention_days", int)
    if days is not None and days < 1:
        fail("retention_days must be at least 1", "retention_days")


# --- detections --------------------------------------------------------------------

def _rule(body: Body, ctx: ValidationContext) -> None:
    name_of(body, "id", RULE_ID, "lower-case letters, digits, . _ - only")
    name_of(body, "name", NAME)
    one_of(body, "severity", SEVERITIES, required=True)
    one_of(body, "status", RULE_STATUSES)
    if body.get("type") == "correlation":
        need(body, "entity")
        if duration(body, "within") is None:
            fail("within is required for a correlation rule", "within")
        if not any(body.get(key) for key in ("sequence", "all_of", "any_of")):
            fail("a correlation rule needs sequence, all_of or any_of", "sequence")
    else:
        if body.get("type") not in (None, "query", "new_value"):
            fail("type must be query, new_value or correlation", "type")
        if body.get("type") == "new_value" and not body.get("fields"):
            fail("a new_value rule needs fields: the fields whose first-seen values raise the alert",
                 "fields")
        if not need(body, "query").strip():
            fail("query is required", "query")
    window = duration(body, "window")
    every = duration(body, "every")
    duration(body, "dedup")
    if window is not None and window > MAX_WINDOW_SECONDS:
        fail("window may be at most 30d", "window")
    # A correlation rule looks back over `within`, not over `window`.
    span = window
    if body.get("type") == "correlation":
        span = duration(body, "within") if window is None else window
    if every is not None and every > (span if span is not None else 300):
        fail("every must not exceed %s"
             % ("within" if body.get("type") == "correlation" and window is None else "window"),
             "every")
    strings(body, "tags")
    strings(body, "sinks")
    strings(body, "group_by")


def _rule_exception(body: Body, ctx: ValidationContext) -> None:
    refers(body, "rule_id", "rules", ctx, required=True)
    if not need(body, "filter").strip():
        fail("filter is required", "filter")
    if "|" in _unquoted(body["filter"]):
        fail("an exception is a filter; it cannot contain pipeline stages", "filter")
    need(body, "reason")
    opt(body, "author", str)
    opt(body, "expires_at", str)
    opt(body, "enabled", bool)


def _alert(body: Body, ctx: ValidationContext) -> None:
    need(body, "rule_id")
    one_of(body, "status", ALERT_STATUSES)
    one_of(body, "severity", SEVERITIES)
    one_of(body, "resolution", ALERT_RESOLUTIONS)
    opt(body, "assignee", str)
    objects(body, "notes")


def _sink_types() -> Dict[str, Any]:
    """Sink type name to the config fields it needs, from `trailgrep.sinks`."""
    try:
        from trailgrep.sinks import list_sink_types  # lazy: sinks is a higher layer
    except ImportError:
        return dict(SINK_REQUIRED)
    return {item.name: tuple(field.name for field in item.fields if field.required)
            for item in list_sink_types()}


def _sink(body: Body, ctx: ValidationContext) -> None:
    """A sink has a name, a known type and the settings that type cannot work without.

    This is the store's floor. The full check of a sink (addresses, templates, options)
    is `trailgrep.sinks.validate_sink`, which the API runs before it saves.
    """
    name_of(body)
    types = _sink_types()
    kind = one_of(body, "type", sorted(types), required=True)
    config = need(body, "config", dict)
    if not config:
        fail("a %s sink needs its settings in config" % kind, "config")
    for field in types[kind]:
        if config.get(field) in (None, "", [], {}):
            fail("a %s sink needs config.%s" % (kind, field), "config.%s" % field)
    headers = config.get("headers")
    if headers is not None and not isinstance(headers, dict):
        fail("config.headers must be an object of header name to value", "config.headers")
    if kind == "webhook":
        url(config, "url", required=True)
    if kind == "jira":
        url(config, "base_url", required=True)
    opt(body, "enabled", bool)


def _rule_pack(body: Body, ctx: ValidationContext) -> None:
    name_of(body, "id", RULE_ID, "lower-case letters, digits, . _ - only")
    opt(body, "version", str)
    one_of(body, "status", ("installed", "available", "update_available"))
    strings(body, "rules")


def _unquoted(text: str) -> str:
    """The text with quoted and backticked parts blanked, to look for operators."""
    out = []
    quote = None
    skip = False
    for char in text:
        if skip:
            skip = False
            out.append(" ")
        elif quote:
            if char == "\\" and quote != "`":
                skip = True
            elif char == quote:
                quote = None
            out.append(" ")
        elif char in "\"'`":
            quote = char
            out.append(" ")
        else:
            out.append(char)
    return "".join(out)


# --- library -----------------------------------------------------------------------

def _lookup_table(body: Body, ctx: ValidationContext) -> None:
    name_of(body, "name", IDENT, "letters, digits, _ and -, not starting with a digit")
    size = opt(body, "size_bytes", int)
    if size is not None and not 0 <= size <= MAX_LOOKUP_BYTES:
        fail("a lookup table may be at most 200 MB", "size_bytes")
    strings(body, "columns")


def _saved_query(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    if not need(body, "query").strip():
        fail("query is required", "query")
    strings(body, "tags")


def _dashboard(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    for number, panel in enumerate(objects(body, "panels", ("query", "chart"))):
        if not isinstance(panel["query"], str) or not isinstance(panel["chart"], str):
            fail("panels.%d needs a query and a chart type as text" % number,
                 "panels.%d" % number)


def _report(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    need(body, "schedule")
    refers(body, "dashboard_id", "dashboards", ctx)
    objects(body, "queries", ("query",))
    delivery = opt(body, "delivery", dict)
    if delivery is not None:
        kind = one_of(delivery, "type", REPORT_DELIVERY_TYPES, required=True)
        if kind == "sink":
            reference = delivery.get("sink_id")
            if not isinstance(reference, str) or not reference.strip():
                fail("delivery.sink_id is required for a delivery of type sink: the id "
                     "or name of the sink that gets the summary", "delivery.sink_id")
    opt(body, "enabled", bool)


# --- triage and response -----------------------------------------------------------

def _case(body: Body, ctx: ValidationContext) -> None:
    title = need(body, "title")
    if len(title) > 300 or title != title.strip():
        fail("title must be at most 300 characters with no surrounding space", "title")
    one_of(body, "severity", SEVERITIES)
    one_of(body, "status", CASE_STATUSES)
    opt(body, "owner", str)
    strings(body, "alerts")
    objects(body, "notes", ("text",))
    for number, task in enumerate(objects(body, "tasks", ("title",))):
        if task.get("done") is not None and not isinstance(task["done"], bool):
            fail("tasks.%d.done must be true or false" % number, "tasks.%d.done" % number)
    for number, pin in enumerate(objects(body, "pins", ("kind",))):
        if pin["kind"] not in ("event", "query", "saved_query"):
            fail("pins.%d.kind must be event, query or saved_query" % number,
                 "pins.%d.kind" % number)


def entity_id(kind: Any, value: Any) -> str:
    """The record id of an entity: `<kind>:<value>`."""
    return "%s:%s" % (kind, value)


def _entity(body: Body, ctx: ValidationContext) -> None:
    kind = one_of(body, "kind", ENTITY_KINDS, required=True)
    value = need(body, "value")
    if len(value) > 200 or value != value.strip():
        fail("value must be at most 200 characters with no surrounding space", "value")
    if ctx.id != entity_id(kind, value):
        fail("an entity's id is <kind>:<value>", "id")
    objects(body, "notes", ("text",))
    strings(body, "tags")
    opt(body, "watched", bool)


def _playbook(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    if not objects(body, "steps", ("action",)):
        fail("a playbook needs at least one step", "steps")
    opt(body, "requires_approval", bool)
    opt(body, "enabled", bool)


def _playbook_run(body: Body, ctx: ValidationContext) -> None:
    refers(body, "playbook_id", "playbooks", ctx, required=True)
    one_of(body, "status", RUN_STATUSES, required=True)
    opt(body, "requested_by", str)
    opt(body, "approved_by", str)
    objects(body, "results")


# --- administration ----------------------------------------------------------------

def _user(body: Body, ctx: ValidationContext) -> None:
    name_of(body, "username", USERNAME, "1 to 254 characters with no spaces")
    email = opt(body, "email", str)
    if email is not None and not re.match(r"^[^@\s]+@[^@\s]+\Z", email):
        fail("email is not valid", "email")
    opt(body, "display_name", str)
    opt(body, "active", bool)
    one_of(body, "type", ("human", "service"))
    one_of(body, "source", ("local", "sso", "scim"))
    for field in ("roles", "sso_roles", "scim_roles"):
        strings(body, field)
    opt(body, "password_hash", str)
    opt(body, "external_id", str)
    opt(body, "sso", dict)


def _group(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    strings(body, "members")
    strings(body, "roles")
    opt(body, "external_id", str)
    one_of(body, "source", ("local", "sso", "scim"))


def _role(body: Body, ctx: ValidationContext) -> None:
    from trailgrep.auth.permissions import role_problem  # lazy: auth imports the store
    name_of(body, "name", SLUG, "lower-case letters, digits, : . _ - only; at most 64")
    problem = role_problem(body)
    if problem:
        fail(problem[1], problem[0])


def _api_key(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    refers(body, "user_id", "users", ctx, required=True)
    if not HEX64.match(str(body.get("key_hash", ""))):
        fail("key_hash must be a SHA-256 hex digest", "key_hash")
    need(body, "prefix")
    strings(body, "roles")
    opt(body, "expires_at", str)


def _session(body: Body, ctx: ValidationContext) -> None:
    need(body, "user_id")
    if not HEX64.match(str(body.get("token_hash", ""))):
        fail("token_hash must be a SHA-256 hex digest", "token_hash")
    need(body, "expires_at", (int, float))


def _setting(body: Body, ctx: ValidationContext) -> None:
    name = name_of(body, "name", SLUG, "lower-case letters, digits, : . _ - only")
    if "value" not in body:
        fail("value is required", "value")
    if name == "auth":
        from trailgrep.auth.config import settings_problem  # lazy: auth imports the store
        problem = settings_problem(body["value"])
        if problem:
            fail(problem[1], "value.%s" % problem[0])


def _git_sync(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    one_of(body, "mode", ("poll", "push"))
    one_of(body, "provider", ("github", "gitlab", "bitbucket", "other"))
    url(body, "repo_url")
    opt(body, "branch", str)
    opt(body, "path", str)
    duration(body, "interval")
    opt(body, "enabled", bool)


def _sso_connection(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    if body.get("type", "oidc") == "saml":
        fail("SAML is not supported; create an OIDC connection instead (Okta, Entra ID "
             "and Google all offer OIDC)", "type")
    one_of(body, "type", ("oidc",))
    url(body, "issuer", required=True, https_only=True)
    need(body, "client_id")
    for field in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"):
        url(body, field, https_only=True)
    alg = one_of(body, "id_token_alg", ("RS256", "HS256"))
    if alg == "HS256" and not body.get("client_secret"):
        fail("HS256 ID tokens are verified with the client secret; set client_secret",
             "client_secret")
    for field in ("scopes", "default_roles", "allowed_domains"):
        strings(body, field)
    mapping = opt(body, "group_role_map", dict) or {}
    for group, roles in mapping.items():
        if not isinstance(roles, list) or not all(isinstance(item, str) and item for item in roles):
            fail("group_role_map.%s must be a list of role names" % group, "group_role_map")
    for field in ("jit", "enabled", "link_local_users"):
        opt(body, field, bool)
    for field in ("username_claim", "groups_claim"):
        opt(body, field, str)
    one_of(body, "token_auth_method", ("client_secret_basic", "client_secret_post"))


def _sso_login(body: Body, ctx: ValidationContext) -> None:
    need(body, "state")
    need(body, "connection_id")
    need(body, "expires_at", (int, float))


def _scim_token(body: Body, ctx: ValidationContext) -> None:
    name_of(body)
    if not HEX64.match(str(body.get("token_hash", ""))):
        fail("token_hash must be a SHA-256 hex digest", "token_hash")


BUILTIN = {
    "sources": _source, "storage_accounts": _storage_account, "indexes": _index,
    "index_rules": _index_rule, "collect_rules": _collect_rule, "backfills": _backfill,
    "connections": _connection, "rules": _rule, "rule_exceptions": _rule_exception,
    "rule_packs": _rule_pack, "alerts": _alert, "sinks": _sink,
    "lookup_tables": _lookup_table, "saved_queries": _saved_query,
    "dashboards": _dashboard, "reports": _report, "cases": _case, "entities": _entity,
    "playbooks": _playbook, "playbook_runs": _playbook_run, "users": _user,
    "groups": _group, "roles": _role, "api_keys": _api_key, "sessions": _session,
    "settings": _setting, "git_sync_configs": _git_sync,
    "sso_connections": _sso_connection, "sso_logins": _sso_login,
    "scim_tokens": _scim_token,
}

for _kind, _hook in BUILTIN.items():
    _hooks = kind_spec(_kind).validators
    if _hook not in _hooks:
        _hooks.insert(0, _hook)
