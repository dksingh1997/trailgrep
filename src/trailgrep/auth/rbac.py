"""Principals, authorization and data scope.

    access = AccessControl(store)
    access.authorize(principal, "rules:write")            # raises Forbidden, or returns True
    if access.allowed(principal, "sinks:read"): ...       # True or False, never raises
    indexes, filters, masked = access.data_scope(principal)

Rules:

- Deny by default. A permission that is not in the catalogue is denied for everyone,
  the admin role included, so a typo in a caller can never open a door.
- Nothing is cached. Every call reads the user, the groups and the roles again, so a
  role that is removed, a user that is disabled, a key that expires or a session that is
  revoked, runs out, sits idle too long or no longer satisfies two-step sign-in stops
  working on the very next call, even for a principal object obtained earlier.
- A principal with several roles holds the union of their permissions. Data scope
  combines per index as described in `trailgrep.auth.scope`.
- An API key acts as its owner, limited to the roles listed on the key. A role the
  owner no longer holds is not honoured.
- A service account may carry a narrower data scope of its own (`scope` on the account).
  It is applied to every role the account holds, so it can only take data away.
"""

import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from . import config, sessionstate
from .errors import Forbidden, UnknownPermission
from .permissions import (ALL, PERMISSIONS, SYSTEM_INDEX_PERMISSIONS, builtin_role,
                          expand)
from .permissions import BUILTIN_ROLES
from .scope import DataScope, Grant, narrowed

INDEX_PERMISSIONS = ("query:run", "indexes:read")  # may be checked for one index
_INDEX_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,254}\Z")

SYSTEM = "system"
USER = "user"
API_KEY = "api_key"


class Principal:
    """Who is making a request. Holds identity only; rights are looked up live.

    An API key acts as the user it belongs to (`user_id`). When somebody else made the
    key, `key_created_by` is that person's user id: what the key does is recorded under
    its owner's name, and this says who actually holds it.
    """

    __slots__ = ("kind", "user_id", "username", "key_id", "session_id", "via", "ip",
                 "display_name", "key_created_by")

    def __init__(self, kind: str, user_id: Optional[str] = None,
                 username: Optional[str] = None, key_id: Optional[str] = None,
                 session_id: Optional[str] = None, via: Optional[str] = None,
                 ip: Optional[str] = None, display_name: Optional[str] = None,
                 key_created_by: Optional[str] = None):
        if kind not in (SYSTEM, USER, API_KEY):
            raise ValueError("principal kind must be system, user or api_key")
        self.kind = kind
        self.user_id = user_id
        self.username = username
        self.key_id = key_id
        self.session_id = session_id
        self.via = via
        self.ip = ip
        self.display_name = display_name
        self.key_created_by = key_created_by if kind == API_KEY else None

    @classmethod
    def system(cls) -> "Principal":
        """The principal detection rules and scheduled reports run as. Not scoped."""
        return cls(SYSTEM, username="system", via="system")

    @property
    def id(self) -> str:
        if self.kind == API_KEY:
            return self.key_id or ""
        return self.user_id or SYSTEM

    def audit_actor(self) -> Dict[str, Any]:
        """The actor of an audit record. For a key that someone other than its owner
        made, `key_created_by` is there too: "key owned by X, created by Y"."""
        return {"id": self.id, "type": self.kind, "name": self.username,
                "user_id": self.user_id, "key_id": self.key_id,
                "session_id": self.session_id, "via": self.via, "ip": self.ip,
                "key_created_by": self.key_created_by}

    def __repr__(self) -> str:
        return "Principal(%s %s)" % (self.kind, self.username or self.id)


class Access:
    """A principal's rights at one moment. Build one per request with
    `AccessControl.context()` and do not keep it."""

    def __init__(self, principal: Principal, live: bool, roles: Sequence[Dict[str, Any]],
                 reason: str = "", self_service_keys: bool = True, narrow: Any = None):
        self.principal = principal
        self.live = live
        self.reason = reason
        self.roles = list(roles)
        self.role_names = [role["name"] for role in self.roles]
        self.permissions = set()  # type: Set[str]
        self.narrow = narrow if isinstance(narrow, dict) and narrow else None
        grants = []
        for role in self.roles:
            held = expand(role.get("permissions") or [])
            self.permissions |= held
            grants.append(narrowed(Grant(
                role["name"], role.get("indexes") or (), role.get("restriction_filter"),
                role.get("masked_fields") or (),
                [name for name, needed in SYSTEM_INDEX_PERMISSIONS.items() if needed in held]),
                self.narrow))
        self.scope = DataScope(grants)
        self._self_service_keys = self_service_keys

    def explain(self, permission: Any, resource: Any = None) -> Tuple[bool, str]:
        """(allowed, reason). The reason is for logs and audit, not for the caller."""
        if not isinstance(permission, str):
            return False, "unknown permission"
        base = permission
        if base not in PERMISSIONS and base.count(":") == 2 and resource is None:
            # `indexes:read:<name>` and `query:run:<name>` name one index.
            head, action, rest = base.split(":")
            base = "%s:%s" % (head, action)
            if base not in INDEX_PERMISSIONS:
                return False, "unknown permission"
            resource = rest
        if base not in PERMISSIONS:
            return False, "unknown permission"
        if not self.live:
            return False, self.reason or "principal is not active"
        if base in ("keys:manage", "keys:read") and resource is not None:
            if base in self.permissions:
                return True, "granted"
            own = self.principal.user_id is not None and resource == self.principal.user_id
            if own and (base == "keys:read" or (self.principal.kind == USER
                                                and self._self_service_keys)):
                return True, "own keys"
            return False, "missing permission %s" % base
        if base not in self.permissions:
            return False, "missing permission %s" % base
        if base in INDEX_PERMISSIONS and resource is not None:
            if not isinstance(resource, str) or not _INDEX_NAME.match(resource):
                return False, "not an index name"
            if not self.scope.allows(resource):
                return False, "index is outside the data scope"
        return True, "granted"

    def allowed(self, permission: Any, resource: Any = None) -> bool:
        return self.explain(permission, resource)[0]


class AccessControl:
    """Authorization bound to a store."""

    def __init__(self, store: Any):
        self.store = store

    # --- roles ---------------------------------------------------------------------------

    def role(self, name: str) -> Optional[Dict[str, Any]]:
        """A role body by name: built-in first, then custom. None when unknown."""
        if not isinstance(name, str):
            return None
        role = builtin_role(name)
        if role is not None:
            return role
        record = self.store.find("roles", name)
        if record is None:
            return None
        body = dict(record.body)
        body["builtin"] = False
        return body

    def list_roles(self) -> List[Dict[str, Any]]:
        roles = [builtin_role(name) for name in BUILTIN_ROLES]
        for record in self.store.list_all("roles"):
            body = dict(record.body)
            body["builtin"] = False
            roles.append(body)
        return [role for role in roles if role is not None]

    def _scim_role(self, value: str, role_map: Dict[str, Any]) -> Optional[str]:
        mapped = role_map.get(value)
        if isinstance(mapped, str):
            return mapped
        prefixed = "scim:%s" % value
        return prefixed if self.store.exists("roles", prefixed) else None

    def user_role_names(self, user_body: Dict[str, Any], user_id: str) -> List[str]:
        """Every role name a user holds: direct, from single sign-on, from SCIM and
        through groups. Names that match no role are kept out later, in `context`."""
        names = []  # type: List[str]

        def add(name: Any) -> None:
            if isinstance(name, str) and name and name not in names:
                names.append(name)

        for name in user_body.get("roles") or []:
            add(name)
        for name in user_body.get("sso_roles") or []:
            add(name)
        values = user_body.get("scim_roles") or []
        if values:
            scim = self.store.get_setting("scim", None)
            role_map = scim.get("role_map", {}) if isinstance(scim, dict) else {}
            for value in values:
                add(self._scim_role(value, role_map if isinstance(role_map, dict) else {}))
        for group in self.store.list_all("groups"):
            if user_id in (group.body.get("members") or []):
                for name in group.body.get("roles") or []:
                    add(name)
        return names

    # --- live rights -----------------------------------------------------------------

    def context(self, principal: Any) -> Access:
        """Read the principal's current rights from the store."""
        if not isinstance(principal, Principal):
            return Access(Principal(USER), False, [], "not a principal")
        if principal.kind == SYSTEM:
            return Access(principal, True, [{
                "name": SYSTEM, "permissions": [ALL], "indexes": ["*"]}])
        user = self.store.find("users", principal.user_id) if principal.user_id else None
        if user is None:
            return Access(principal, False, [], "user does not exist")
        if user.body.get("active") is False:
            return Access(principal, False, [], "user is disabled")
        now = self.store.now()
        names = self.user_role_names(user.body, user.id)
        if principal.kind == API_KEY:
            key = self.store.find("api_keys", principal.key_id) if principal.key_id else None
            if key is None or key.body.get("user_id") != user.id:
                return Access(principal, False, [], "API key was revoked")
            expires = key.body.get("expires_at")
            if expires is not None and _epoch(expires) <= now:
                return Access(principal, False, [], "API key has expired")
            carried = key.body.get("roles") or []
            names = [name for name in names if name in carried]
        settings = config.load(self.store)
        if principal.kind != API_KEY and principal.session_id:
            session = self.store.find("sessions", principal.session_id)
            if session is None or session.body.get("user_id") != user.id:
                return Access(principal, False, [], "session was revoked")
            why = sessionstate.problem(self.store, session.body, settings, now)
            if why == sessionstate.EXPIRED:
                return Access(principal, False, [], "session has expired")
            if why == sessionstate.IDLE:
                return Access(principal, False, [], "session was idle too long")
            if why is not None:
                return Access(principal, False, [], why)
        roles = [role for role in (self.role(name) for name in names) if role is not None]
        return Access(principal, True, roles, self_service_keys=settings["self_service_keys"],
                      narrow=account_scope(user.body))

    def allowed(self, principal: Any, permission: Any, resource: Any = None) -> bool:
        """True when the principal may do this now. Never raises; never audits."""
        return self.context(principal).allowed(permission, resource)

    def authorize(self, principal: Any, permission: Any, resource: Any = None,
                  audit: bool = True) -> bool:
        """Return True when allowed; raise Forbidden when not.

        resource: for `query:run` and `indexes:read`, an index name that must be inside
        the data scope; for `keys:manage` and `keys:read`, the user id that owns the
        key (users may manage their own keys). `indexes:read:<name>` is accepted as a
        spelling of permission `indexes:read` with resource `<name>`.
        A denial is written to the audit outbox unless `audit=False`.
        """
        access = self.context(principal)
        ok, reason = access.explain(permission, resource)
        if ok:
            return True
        if audit:
            actor = principal if isinstance(principal, Principal) else None
            detail = {"permission": str(permission)[:200], "reason": reason}
            if isinstance(resource, str):
                detail["resource"] = resource[:200]
            self.store.record_audit(actor, "access.denied", outcome="denied", detail=detail)
        if reason == "unknown permission":
            raise UnknownPermission("permission %r does not exist" % (permission,),
                                    permission=str(permission), reason=reason)
        raise Forbidden("you do not have permission to do this (%s)"
                        % (permission if isinstance(permission, str) else "?"),
                        permission=str(permission), reason=reason)

    def permissions(self, principal: Any) -> List[str]:
        access = self.context(principal)
        return sorted(access.permissions) if access.live else []

    def role_names(self, principal: Any) -> List[str]:
        access = self.context(principal)
        return access.role_names if access.live else []

    def data_scope(self, principal: Any) -> DataScope:
        """`(allowed_indexes, restriction_filter_texts, masked_fields)`, and the exact
        per-index answers through `for_index` and `partition`. A principal that is not
        active gets an empty scope."""
        access = self.context(principal)
        return access.scope if access.live else DataScope([])

    def authorize_rule_change(self, principal: Any, old_status: Optional[str],
                              new_status: Optional[str], audit: bool = True) -> bool:
        """Check a rule create, update or delete.

        old_status is None for a create, new_status None for a delete. `rules:write`
        alone covers rules that are and stay in `staging`. Anything that makes a rule
        live, or touches a rule that is `active` or `paused`, also needs
        `rules:promote`.
        """
        self.authorize(principal, "rules:write", audit=audit)
        staged = (old_status in (None, "staging")) and (new_status in (None, "staging"))
        if not staged:
            self.authorize(principal, "rules:promote", audit=audit)
        return True

    def me(self, principal: Any) -> Dict[str, Any]:
        """The body of `GET /v1/me`: user, roles, permissions and data scope."""
        access = self.context(principal)
        if not access.live:
            raise Forbidden("this account is no longer active", reason=access.reason)
        user = None  # type: Optional[Dict[str, Any]]
        if principal.kind != SYSTEM:
            record = self.store.get("users", principal.user_id)
            body = record.body
            user = {"id": record.id, "username": body.get("username"),
                    "email": body.get("email"), "display_name": body.get("display_name"),
                    "type": body.get("type", "human"), "source": body.get("source", "local")}
        return {
            "user": user,
            "auth": {"kind": principal.kind, "via": principal.via, "key_id": principal.key_id,
                     "session_id": principal.session_id},
            "roles": access.role_names,
            "permissions": sorted(access.permissions),
            "data_scope": access.scope.to_dict(),
        }


def is_service(user_body: Any) -> bool:
    """True for a service account: a `users` record of type `service`."""
    return isinstance(user_body, dict) and user_body.get("type") == "service"


def account_scope(user_body: Any) -> Optional[Dict[str, Any]]:
    """The narrower data scope a service account carries on top of its roles, or None."""
    scope = user_body.get("scope") if is_service(user_body) else None
    return scope if isinstance(scope, dict) and scope else None


def _epoch(value: Any) -> float:
    """Epoch seconds from a number or the RFC 3339 text the store writes."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    from trailgrep.store.records import parse_timestamp
    try:
        return parse_timestamp(str(value))
    except Exception:
        return 0.0  # unreadable expiry: treat as long expired
