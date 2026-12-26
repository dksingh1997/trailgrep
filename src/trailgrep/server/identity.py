"""Response shapes for the caller, users, roles, API keys and sessions.

The shapes follow the web app's fixtures (`web/mockgen/core.py`): lists are
`{"items", "total", "next"}`, a role carries its data scope both nested and flat, and a
user has `name`, `status` and `auth`. Nothing here returns a hash or a secret.
"""

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.auth.permissions import ALL, ALL_READ
from trailgrep.auth.scope import or_filters
from trailgrep.auth.web import csrf_token
from trailgrep.store import timestamp

__all__ = ["listing", "workspace", "me_payload", "user_view", "role_view", "key_view",
           "session_view", "role_body", "role_body_problem", "store_page"]

WORKSPACE_ID = "ws_main"
DEFAULT_LIMIT = 50
MAX_LIMIT = 500


def listing(items: Sequence[Any], next_cursor: Optional[str] = None,
            total: Optional[int] = None) -> Dict[str, Any]:
    return {"items": list(items), "next": next_cursor,
            "total": len(items) if total is None else total}


def page_args(request: Any) -> Dict[str, Any]:
    """`?limit=` (default 50, at most 500) and `?cursor=`."""
    return {"limit": request.int_query("limit", DEFAULT_LIMIT, minimum=1, maximum=MAX_LIMIT),
            "cursor": request.str_query("cursor")}


def store_page(app: Any, request: Any, kind: str, filters: Optional[Mapping[str, Any]] = None,
               view: Any = None, order: str = "asc") -> Dict[str, Any]:
    """One page of a store kind as a list response."""
    args = page_args(request)
    page = app.store.list(kind, filters, args["limit"], args["cursor"], order)
    items = [view(record) if view else record_view(record) for record in page.items]
    return listing(items, page.next_cursor, app.store.count(kind, filters))


def record_view(record: Any) -> Dict[str, Any]:
    """A stored resource as the API shows it: its body plus id, version and times."""
    shown = dict(record.body)
    shown.update({"id": record.id, "version": record.version,
                  "created_at": record.created_at, "updated_at": record.updated_at})
    return shown


def workspace(app: Any) -> Dict[str, Any]:
    from .app import VERSION
    setting = app.store.get_setting("workspace", None)
    name = setting.get("name") if isinstance(setting, Mapping) else None
    return {"id": WORKSPACE_ID, "name": name or app.config["workspace_name"],
            "deployment": "self-hosted", "version": VERSION}


def _grants(access: Any) -> List[str]:
    """The catalogue permissions a caller holds, plus the wildcards its roles grant as
    written (`*`, `rules:*`, `*:read`), which the web app understands too."""
    held = sorted(access.permissions)
    for role in access.roles:
        for grant in role.get("permissions") or []:
            if isinstance(grant, str) and (grant in (ALL, ALL_READ) or grant.endswith(":*")) \
                    and grant not in held:
                held.append(grant)
    return held


def me_payload(app: Any, principal: Any, access: Any = None,
               session_token: Optional[str] = None) -> Dict[str, Any]:
    """`GET /v1/me`: the caller, the workspace, roles, permissions and data scope. With a
    cookie session it also carries the CSRF token and when the session ends."""
    payload = app.access.me(principal)
    access = access or app.access.context(principal)
    user = payload.get("user") or {"id": principal.id, "username": principal.username,
                                   "email": None, "display_name": None, "type": "system",
                                   "source": "system"}
    user["name"] = user.get("display_name") or user.get("username")
    user["auth"] = principal.via or principal.kind
    payload["user"] = user
    payload["workspace"] = workspace(app)
    payload["roles"] = [{"id": name, "name": name} for name in payload.get("roles") or []]
    payload["permissions"] = _grants(access)
    scope = payload.get("data_scope") or {}
    scope["restriction_filter"] = or_filters(scope.get("restriction_filters") or [])
    payload["data_scope"] = scope
    if session_token:
        payload["csrf_token"] = csrf_token(session_token)
    if principal.session_id:
        record = app.store.find("sessions", principal.session_id)
        if record is not None:
            payload["session"] = {"id": record.id,
                                  "expires_at": timestamp(float(record.body["expires_at"]))}
    return payload


def user_view(app: Any, record: Any) -> Dict[str, Any]:
    """A user. Reads the private fields only to say whether a password is set and
    whether the account is locked; the hash itself never leaves."""
    private = app.store.find("users", record.id, private=True)
    hidden = private.body if private is not None else {}
    body = record.body
    active = body.get("active") is not False
    has_password = bool(hidden.get("password_hash"))
    linked = bool((body.get("sso") or {}).get("subject")) or body.get("source") in ("sso", "scim")
    if not active:
        status = "disabled"
    elif not has_password and not linked and body.get("type", "human") == "human":
        status = "invited"  # exists, but cannot sign in until a password is set
    else:
        status = "active"
    locked_until = float((hidden.get("auth_state") or {}).get("locked_until") or 0)
    return {
        "id": record.id, "username": body.get("username"),
        "name": body.get("display_name") or body.get("username"),
        "display_name": body.get("display_name"), "email": body.get("email"),
        "roles": list(body.get("roles") or []),
        "effective_roles": [name for name in app.access.user_role_names(body, record.id)
                            if app.access.role(name) is not None],
        "status": status, "active": active, "type": body.get("type", "human"),
        "source": body.get("source", "local"),
        "auth": "sso" if linked else ("password" if has_password else "none"),
        "locked": locked_until > app.store.now(),
        "last_seen_at": body.get("last_login_at"),
        "created_at": record.created_at, "updated_at": record.updated_at,
        "version": record.version,
    }


def role_view(role: Mapping[str, Any], user_count: Optional[int] = None,
              record: Any = None) -> Dict[str, Any]:
    name = role.get("name")
    scope = {"indexes": list(role.get("indexes") or []),
             "restriction_filter": role.get("restriction_filter"),
             "masked_fields": list(role.get("masked_fields") or [])}
    shown = {"id": name, "name": name, "builtin": bool(role.get("builtin")),
             "description": role.get("description") or "",
             "permissions": list(role.get("permissions") or []), "data_scope": scope,
             "user_count": user_count}
    shown.update(scope)
    if record is not None:
        shown.update({"version": record.version, "created_at": record.created_at,
                      "updated_at": record.updated_at})
    return shown


_SCOPE_KEYS = ("indexes", "restriction_filter", "masked_fields")
#: What a role body may carry: what can be set, and what a GET returns, so that a role read
#: and sent back unchanged is accepted.
_ROLE_KEYS = frozenset(("name", "description", "permissions", "data_scope", "version", "id",
                        "builtin", "user_count", "created_at", "updated_at") + _SCOPE_KEYS)
_ROLE_KEY_HINTS = {"filter": "restriction_filter", "restriction": "restriction_filter",
                   "query": "restriction_filter", "masked": "masked_fields",
                   "mask": "masked_fields", "masks": "masked_fields",
                   "mask_fields": "masked_fields", "index": "indexes",
                   "index_patterns": "indexes", "scope": "data_scope",
                   "grants": "permissions", "permission": "permissions"}


def role_body_problem(body: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
    """(field, message) for a key a role body may not carry, or None.

    A role limits what its holders see. A misspelt key that was dropped without a word would
    store a role that limits less than its author asked for, so every unknown key is a fault."""
    for key in body:
        if key not in _ROLE_KEYS:
            return (str(key), _unknown_key(str(key), "a role", sorted(
                _ROLE_KEYS - {"id", "builtin", "user_count", "created_at", "updated_at"})))
    scope = body.get("data_scope")
    if scope is None:
        return None
    if not isinstance(scope, Mapping):
        return ("data_scope", "data_scope must be an object with indexes, restriction_filter "
                              "and masked_fields")
    for key in scope:
        if key not in _SCOPE_KEYS:
            return ("data_scope.%s" % key, _unknown_key(str(key), "data_scope", _SCOPE_KEYS))
    for key in _SCOPE_KEYS:
        if key in body and key in scope and body[key] != scope[key]:
            return (key, "%s is given twice with different values: once in the role and once "
                         "in data_scope. Send it once." % key)
    return None


def _unknown_key(key: str, where: str, known: Sequence[str]) -> str:
    hint = _ROLE_KEY_HINTS.get(key.lower())
    message = "%s is not a field of %s" % (key, where)
    if hint and hint in known:
        return "%s; did you mean %s? Nothing was saved." % (message, hint)
    return "%s; the fields are %s. Nothing was saved." % (message, ", ".join(known))


def role_body(body: Mapping[str, Any], name: Optional[str] = None) -> Dict[str, Any]:
    """The stored form of a role from a request body. The data scope may be sent nested
    (`data_scope`), as the web app does, or flat. Check the body with `role_body_problem`
    first: this copies the fields it knows and nothing else."""
    scope = body.get("data_scope") if isinstance(body.get("data_scope"), Mapping) else {}
    stored = {"name": name if name is not None else body.get("name")}  # type: Dict[str, Any]
    for key in ("description", "permissions"):
        if body.get(key) is not None:
            stored[key] = body[key]
    for key in ("indexes", "restriction_filter", "masked_fields"):
        value = body[key] if key in body else scope.get(key)
        if value is not None and value != "":
            stored[key] = value
    stored.setdefault("permissions", [])
    stored.setdefault("indexes", [])
    return stored


def key_view(record: Any, owners: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    body = record.body
    return {"id": record.id, "name": body.get("name"), "prefix": body.get("prefix"),
            "roles": list(body.get("roles") or []), "user_id": body.get("user_id"),
            "owner": (owners or {}).get(body.get("user_id")),
            "created_by": (owners or {}).get(record.created_by, record.created_by),
            "created_at": record.created_at, "last_used_at": body.get("last_used_at"),
            "last_used_ip": body.get("last_used_ip"), "expires_at": body.get("expires_at")}


def session_view(record: Any, current: Optional[str] = None,
                 owners: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    body = record.body
    return {"id": record.id, "user_id": body.get("user_id"),
            "user": (owners or {}).get(body.get("user_id")), "via": body.get("via"),
            "ip": body.get("ip"), "user_agent": body.get("user_agent"),
            "started_at": timestamp(float(body.get("started_at") or 0)),
            "last_seen_at": timestamp(float(body.get("last_seen_at") or 0)),
            "expires_at": timestamp(float(body.get("expires_at") or 0)),
            "current": record.id == current}
