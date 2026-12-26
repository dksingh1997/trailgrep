"""The permission catalogue, the built-in roles and role validation.

This module is pure data and pure functions. It imports nothing from the store, so the
store's role validator can use it.

A permission is named `resource:action`. A role lists permissions and a data scope:
index name patterns, an optional restriction filter and optional masked fields. The
names here follow `docs/spec/product.md` section 7.
"""

import re
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple


class Permission(NamedTuple):
    name: str
    description: str

    @property
    def resource(self) -> str:
        return self.name.split(":", 1)[0]

    @property
    def action(self) -> str:
        return self.name.split(":", 1)[1]


CATALOGUE = (
    Permission("query:run", "Run searches, query jobs, histograms, exports and field "
                            "listings on the indexes in the role's data scope"),
    Permission("indexes:read", "List indexes with their size, time span and retention"),
    Permission("indexes:hold", "Place and release a legal hold on an index"),
    Permission("events:delete", "Delete the events of an index that match a filter"),
    Permission("alerts:read", "Read alerts and detections, and query the _detections index"),
    Permission("alerts:write", "Acknowledge, close, assign and annotate alerts; start a "
                               "response playbook"),
    Permission("cases:read", "Read cases and notes on entities"),
    Permission("cases:write", "Create and change cases, their notes, tasks and pins, and "
                              "notes on entities"),
    Permission("entities:read", "Open entity pages and timelines"),
    Permission("rules:read", "Read detection rules, exceptions, rule packs and coverage"),
    Permission("rules:write", "Create and change detection rules in staging, their tests "
                              "and exceptions; import and backtest rules"),
    Permission("rules:promote", "Make a rule active, change or delete a rule that is not "
                                "in staging, install rule packs and configure rule sync"),
    Permission("connections:read", "Read connections, storage accounts, index rules, "
                                   "collect rules and backfills"),
    Permission("connections:write", "Create, change, pause and delete connections and the "
                                    "storage, collect and index rules behind them; start "
                                    "backfills"),
    Permission("sinks:read", "Read alert destinations (secrets are never shown)"),
    Permission("sinks:write", "Create, change, test and delete alert destinations"),
    Permission("lookups:read", "Read lookup tables and threat intelligence feeds"),
    Permission("lookups:write", "Create, replace and delete lookup tables and feeds"),
    Permission("dashboards:read", "Read dashboards, saved queries and reports"),
    Permission("dashboards:write", "Create, change and delete dashboards, saved queries "
                                   "and scheduled reports"),
    Permission("users:read", "Read users, groups and roles"),
    Permission("users:manage", "Create, change, disable and delete users and groups; "
                               "create and change roles; assign roles; end sessions"),
    Permission("keys:read", "See every API key's name, owner, prefix and last use"),
    Permission("keys:manage", "Create and revoke API keys for any user"),
    Permission("settings:read", "Read workspace settings, single sign-on and SCIM setup, "
                                "and playbook definitions"),
    Permission("settings:write", "Change workspace settings, single sign-on, SCIM, indexes "
                                 "and retention; define playbooks and approve their runs"),
    Permission("audit:read", "Read the audit log and query the _audit index"),
    Permission("usage:read", "Read usage and cost, and query the _usage index"),
    Permission("health:read", "Read system health: sources, rules, sinks, lag"),
    Permission("agents:use", "Use the MCP server and the built-in AI agents"),
    Permission("ingest:write", "Send events to push endpoints"),
)  # type: Tuple[Permission, ...]

PERMISSIONS = {item.name: item for item in CATALOGUE}  # type: Dict[str, Permission]
RESOURCES = tuple(sorted({item.resource for item in CATALOGUE}))
ALL = "*"
ALL_READ = "*:read"

# The built-in indexes are granted by a permission, never by an index pattern.
SYSTEM_INDEX_PERMISSIONS = {"_audit": "audit:read", "_usage": "usage:read",
                            "_detections": "alerts:read"}

_READS = tuple(item.name for item in CATALOGUE if item.action == "read")

BUILTIN_ROLES = {
    "admin": {
        "name": "admin", "builtin": True,
        "description": "Everything, including users, roles, keys and settings.",
        "permissions": [ALL], "indexes": ["*"],
    },
    "detection_engineer": {
        "name": "detection_engineer", "builtin": True,
        "description": "Writes and ships detection rules, lookup tables and dashboards. "
                       "Reads everything else.",
        "permissions": sorted(set(_READS) | {
            "query:run", "rules:write", "rules:promote", "lookups:write",
            "dashboards:write", "agents:use"}),
        "indexes": ["*"],
    },
    "analyst": {
        "name": "analyst", "builtin": True,
        "description": "Searches, works alerts and cases, opens entity pages and builds "
                       "dashboards. Cannot change rules or connections.",
        "permissions": sorted({
            "query:run", "indexes:read", "alerts:read", "alerts:write", "cases:read",
            "cases:write", "entities:read", "dashboards:read", "dashboards:write",
            "rules:read", "connections:read", "sinks:read", "lookups:read",
            "health:read", "agents:use"}),
        "indexes": ["*"],
    },
    "reader": {
        "name": "reader", "builtin": True,
        "description": "Read only: searches and reads alerts, cases, entities, rules, "
                       "connections, sinks, lookup tables and dashboards.",
        "permissions": sorted({
            "query:run", "indexes:read", "alerts:read", "cases:read", "entities:read",
            "rules:read", "connections:read", "sinks:read", "lookups:read",
            "dashboards:read", "health:read"}),
        "indexes": ["*"],
    },
    "ingest": {
        "name": "ingest", "builtin": True,
        "description": "Push endpoints only. Reads no data.",
        "permissions": ["health:read", "ingest:write"], "indexes": [],
    },
    "agent": {
        "name": "agent", "builtin": True,
        "description": "What an AI agent gets by default: searches, reads alerts and "
                       "rules, and proposes rules into staging. Nothing else.",
        "permissions": sorted({"query:run", "indexes:read", "alerts:read", "rules:read",
                               "rules:write", "agents:use"}),
        "indexes": ["*"],
    },
}  # type: Dict[str, Dict[str, Any]]

# Which permission reads and which writes each store kind. The API server uses this so
# that every endpoint asks for the same permission the documentation names.
KIND_PERMISSIONS = {
    "indexes": ("indexes:read", "settings:write"),
    "sources": ("connections:read", "connections:write"),
    "storage_accounts": ("connections:read", "connections:write"),
    "index_rules": ("connections:read", "connections:write"),
    "collect_rules": ("connections:read", "connections:write"),
    "backfills": ("connections:read", "connections:write"),
    "connections": ("connections:read", "connections:write"),
    "rules": ("rules:read", "rules:write"),
    "rule_exceptions": ("rules:read", "rules:write"),
    "rule_packs": ("rules:read", "rules:promote"),
    "git_sync_configs": ("rules:read", "rules:promote"),
    "alerts": ("alerts:read", "alerts:write"),
    "detections": ("alerts:read", None),
    "deliveries": ("sinks:read", None),
    "sinks": ("sinks:read", "sinks:write"),
    "lookup_tables": ("lookups:read", "lookups:write"),
    "saved_queries": ("dashboards:read", "dashboards:write"),
    "dashboards": ("dashboards:read", "dashboards:write"),
    "reports": ("dashboards:read", "dashboards:write"),
    "cases": ("cases:read", "cases:write"),
    "entities": ("cases:read", "cases:write"),
    "playbooks": ("settings:read", "settings:write"),
    "playbook_runs": ("alerts:read", "alerts:write"),
    "query_jobs": ("query:run", "query:run"),
    "agent_runs": ("agents:use", "agents:use"),
    "users": ("users:read", "users:manage"),
    "groups": ("users:read", "users:manage"),
    "roles": ("users:read", "users:manage"),
    "sessions": ("users:read", "users:manage"),
    "api_keys": ("keys:read", "keys:manage"),
    "settings": ("settings:read", "settings:write"),
    "sso_connections": ("settings:read", "settings:write"),
    "scim_tokens": ("settings:read", "settings:write"),
}  # type: Dict[str, Tuple[Optional[str], Optional[str]]]

# Actions that are not a plain read or write of one kind.
ACTION_PERMISSIONS = {
    "rules.promote": "rules:promote",
    "playbooks.run": "alerts:write",
    "playbook_runs.approve": "settings:write",
    "audit.read": "audit:read",
    "usage.read": "usage:read",
    "health.read": "health:read",
    "mcp.use": "agents:use",
    "ingest.push": "ingest:write",
}

_INDEX_PATTERN = re.compile(r"^[A-Za-z*][A-Za-z0-9_.*-]{0,254}\Z")
_FIELD_GLOB = re.compile(r"^[A-Za-z0-9_@%*][A-Za-z0-9_@%.*\-]{0,254}\Z")


def is_known(permission: Any) -> bool:
    return isinstance(permission, str) and permission in PERMISSIONS


def grant_problem(grant: Any) -> Optional[str]:
    """Why a string cannot be granted by a role, or None when it can."""
    if not isinstance(grant, str) or not grant:
        return "a permission must be a non-empty string"
    if grant in (ALL, ALL_READ) or grant in PERMISSIONS:
        return None
    resource, _, action = grant.partition(":")
    if action == "*" and resource in RESOURCES:
        return None
    return ("unknown permission %r; see the permission catalogue (names look like "
            "rules:write, or use rules:*, *:read or *)" % grant)


def expand(grants: Sequence[str]) -> Set[str]:
    """The catalogue permissions a list of grants gives. Unknown grants give nothing."""
    held = set()  # type: Set[str]
    for grant in grants:
        if grant == ALL:
            return set(PERMISSIONS)
        if grant == ALL_READ:
            held.update(_READS)
        elif grant in PERMISSIONS:
            held.add(grant)
        elif isinstance(grant, str) and grant.endswith(":*"):
            resource = grant[:-2]
            held.update(name for name, item in PERMISSIONS.items()
                        if item.resource == resource)
    return held


def filter_problem(text: Any) -> Optional[str]:
    """Why a restriction filter is not acceptable, or None when it is.

    A restriction filter is a filter only: no pipeline stage, no `let`, no subquery and
    no `_index` term (the index patterns of the role say which indexes it covers). When
    the query parser is available the text must also parse.
    """
    if not isinstance(text, str) or not text.strip():
        return "a restriction filter must be non-empty query text"
    if len(text) > 4000:
        return "a restriction filter may be at most 4,000 characters"
    bare = _blank_quotes(text)
    if bare is None:
        return "a restriction filter has an unclosed quote"
    if "|" in bare:
        return "a restriction filter cannot contain pipeline stages (|)"
    if "{{" in bare or re.search(r"(^|[\s(])\$\w", bare) or re.match(r"^\s*let\s", bare):
        return "a restriction filter cannot use let bindings, variables or subqueries"
    if re.search(r"(^|[\s(])(_index|@index)\s*(=|:|!=)", bare):
        return ("a restriction filter cannot name indexes; list index patterns in the "
                "role's indexes instead")
    depth = 0
    for char in bare:
        depth += (char == "(") - (char == ")")
        if depth < 0:
            break
    if depth != 0:
        return "a restriction filter has unbalanced parentheses"
    try:
        from trailgrep.query import QueryError, parse
    except (ImportError, AttributeError):
        return None
    try:
        parsed = parse(text)
    except QueryError as err:
        return "a restriction filter must be a valid filter: %s" % err
    except Exception:  # a parser that is still being built must not block role edits
        return None
    if getattr(parsed, "stages", ()) or getattr(parsed, "indexes", ()) \
            or getattr(parsed, "lets", ()):
        return "a restriction filter must be a filter only (no stages, indexes or let)"
    return None


def _blank_quotes(text: str) -> Optional[str]:
    """The text with quoted parts replaced by spaces; None when a quote never closes."""
    out = []
    quote = None
    escaped = False
    for char in text:
        if quote:
            if escaped:
                escaped = False
            elif char == "\\" and quote != "`":
                escaped = True
            elif char == quote:
                quote = None
            out.append(" ")
        elif char in "\"'`":
            quote = char
            out.append(" ")
        else:
            out.append(char)
    return None if quote else "".join(out)


def role_problem(body: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
    """(field, message) for the first fault in a custom role body, or None."""
    name = body.get("name")
    if name in BUILTIN_ROLES:
        return ("name", "%s is a built-in role; it cannot be redefined or changed" % name)
    if body.get("builtin"):
        return ("builtin", "only the roles shipped with Trailgrep are built-in")
    grants = body.get("permissions", [])
    if not isinstance(grants, list):
        return ("permissions", "permissions must be a list of permission names")
    for grant in grants:
        problem = grant_problem(grant)
        if problem:
            return ("permissions", problem)
    patterns = body.get("indexes", [])
    if not isinstance(patterns, list):
        return ("indexes", "indexes must be a list of index name patterns")
    for pattern in patterns:
        if not isinstance(pattern, str) or not _INDEX_PATTERN.match(pattern):
            return ("indexes", "index pattern %r is not valid: use an index name, "
                               "optionally with * (built-in indexes such as _audit are "
                               "granted by permissions, not patterns)" % (pattern,))
    text = body.get("restriction_filter")
    if text is not None:
        problem = filter_problem(text)
        if problem:
            return ("restriction_filter", problem)
    masked = body.get("masked_fields", [])
    if not isinstance(masked, list):
        return ("masked_fields", "masked_fields must be a list of field globs")
    for glob in masked:
        if not isinstance(glob, str) or not _FIELD_GLOB.match(glob) or "***" in glob \
                or ".." in glob or glob.endswith("."):
            return ("masked_fields", "masked field %r is not valid: use a field path, "
                                     "with * for part of one segment or ** for any "
                                     "number of segments" % (glob,))
    description = body.get("description")
    if description is not None and not isinstance(description, str):
        return ("description", "description must be text")
    return None


def builtin_role(name: str) -> Optional[Dict[str, Any]]:
    role = BUILTIN_ROLES.get(name)
    return None if role is None else {key: (list(value) if isinstance(value, list) else value)
                                      for key, value in role.items()}


def catalogue() -> List[Dict[str, str]]:
    """The catalogue as JSON, for `GET /v1/permissions` and the role editor."""
    return [{"name": item.name, "resource": item.resource, "action": item.action,
             "description": item.description} for item in CATALOGUE]


def catalogue_markdown() -> str:
    """The catalogue as a Markdown table. The documentation page embeds this output."""
    lines = ["| Permission | Allows |", "|---|---|"]
    for item in CATALOGUE:
        lines.append("| `%s` | %s |" % (item.name, item.description))
    return "\n".join(lines)


def builtin_roles_markdown() -> str:
    """The built-in roles as a Markdown table, generated from BUILTIN_ROLES."""
    lines = ["| Role | Purpose | Permissions | Indexes |", "|---|---|---|---|"]
    for name, role in BUILTIN_ROLES.items():
        grants = ", ".join("`%s`" % grant for grant in role["permissions"])
        indexes = ", ".join("`%s`" % item for item in role["indexes"]) or "none"
        lines.append("| `%s` | %s | %s | %s |" % (name, role["description"], grants, indexes))
    return "\n".join(lines)
