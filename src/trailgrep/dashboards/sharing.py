"""Who may see and who may change a dashboard or a saved query.

Both carry the same four fields:

    owner_id            the user who owns it (an API key acts as the user it belongs to)
    visibility          "private", "workspace" or "roles"
    shared_with_roles   role names; used when visibility is "roles"
    editors             role names whose holders may change it

The rules:

- See it: the owner; everyone when `workspace`; holders of a role in `shared_with_roles`
  when `roles`; holders of a role in `editors`. To anyone else it does not exist (404).
- Change it: the owner, and holders of a role in `editors`. Only the owner changes who
  may see or change it, and only the owner deletes it.
- Anyone else who can see it and holds the write permission must take ownership first.
  That is recorded in the audit log with the previous owner.
- A caller who may change workspace settings (`settings:write`) can see every one, so
  that nothing is orphaned when its owner leaves. They still take ownership to change it.

Something stored before these fields existed reads as `workspace`, which is how it
behaved then. Its owner is the user who holds the stored owner name.

Seeing a dashboard never widens what data a person can read: every panel runs through
`app.query` as the person looking at it, inside their own data scope.
"""

from typing import Any, Dict, List, Mapping, Optional, Sequence

from trailgrep.store import StoreError, ValidationError

__all__ = ["VISIBILITIES", "FIELDS", "NotOwner", "Viewer", "viewer_of", "visibility_of",
           "is_owner", "can_view", "can_edit", "clean", "owner_fields", "shown", "changed",
           "refuse_edit"]

VISIBILITIES = ("private", "workspace", "roles")
FIELDS = ("visibility", "shared_with_roles", "editors")
DEFAULT = "workspace"
MAX_ROLES = 50
ADMIN_PERMISSION = "settings:write"
WRITE_PERMISSION = "dashboards:write"     # dashboards and saved queries both change with it


class NotOwner(StoreError):
    """Someone who may not change this tried to."""

    code = "forbidden"
    status = 403


class Viewer(object):
    """The caller, as far as sharing cares: who they are and which roles they hold."""

    __slots__ = ("ident", "name", "roles", "admin", "system", "writes")

    def __init__(self, ident: Optional[str], roles: Sequence[str] = (), admin: bool = False,
                 system: bool = False, name: Optional[str] = None, writes: bool = True):
        self.ident = ident
        self.name = name
        self.roles = frozenset(str(role) for role in roles)
        self.admin = bool(admin)
        self.system = bool(system)
        # False when the caller is known to lack the write permission. It only changes
        # what `can_edit` says to them; the routes check the permission themselves.
        self.writes = bool(writes)


def viewer_of(caller: Any, app: Any = None) -> Viewer:
    """The viewer behind a request, a principal or a `Viewer`.

    A request brings its own access context. For a bare principal the roles are looked
    up through `app.access`; without them the caller holds no role. A session and an API
    key of the same user are the same viewer.
    """
    if isinstance(caller, Viewer):
        return caller
    principal = getattr(caller, "principal", caller)
    access = getattr(caller, "access", None) if principal is not caller else None
    if principal is None:
        return Viewer(None)
    if getattr(principal, "kind", None) == "system":
        return Viewer(getattr(principal, "id", None), system=True,
                      name=getattr(principal, "username", None))
    if access is None and app is not None and getattr(app, "access", None) is not None:
        try:
            access = app.access.context(principal)
        except Exception:  # noqa: BLE001 - no roles can be told: the caller holds none
            access = None
    roles = getattr(access, "role_names", None) or ()
    allowed = getattr(access, "allowed", None)
    admin, writes = False, True
    if callable(allowed):
        try:
            admin = bool(allowed(ADMIN_PERMISSION))
        except Exception:  # noqa: BLE001
            admin = False
        try:
            writes = bool(allowed(WRITE_PERMISSION))
        except Exception:  # noqa: BLE001 - unknown: the route decides
            writes = True
    ident = getattr(principal, "user_id", None) or getattr(principal, "id", None)
    return Viewer(ident, roles, admin,
                  name=getattr(principal, "username", None) or ident, writes=writes)


def owner_fields(caller: Any) -> Dict[str, Any]:
    """The fields that say who owns something `caller` made or took over."""
    principal = getattr(caller, "principal", caller)
    if principal is None or isinstance(principal, str):
        return {"owner": principal, "owner_id": None}
    if getattr(principal, "kind", None) == "system":
        return {"owner": getattr(principal, "username", None) or "system", "owner_id": None}
    ident = getattr(principal, "user_id", None) or getattr(principal, "id", None)
    return {"owner": getattr(principal, "username", None) or ident, "owner_id": ident}


def visibility_of(body: Mapping[str, Any]) -> str:
    found = body.get("visibility")
    return found if found in VISIBILITIES else DEFAULT


def _names(value: Any) -> List[str]:
    return [item for item in (value or []) if isinstance(item, str)] \
        if isinstance(value, (list, tuple)) else []


def is_owner(body: Mapping[str, Any], viewer: Viewer, store: Any = None,
             owner_key: str = "owner_id", name_key: str = "owner") -> bool:
    """True when the viewer owns this. Something stored before owners had ids belongs to
    the user who holds the stored owner name."""
    if viewer.system:
        return True
    if not viewer.ident:
        return False
    owner_id = body.get(owner_key)
    if owner_id:
        return owner_id == viewer.ident
    name = body.get(name_key)
    if isinstance(name, str) and name and store is not None:
        try:
            user = store.get_by_unique("users", name)
        except Exception:  # noqa: BLE001 - not a user name
            user = None
        return user is not None and user.id == viewer.ident
    return False


def can_view(body: Mapping[str, Any], viewer: Viewer, store: Any = None, **keys: Any) -> bool:
    if viewer.system or viewer.admin:
        return True
    visibility = visibility_of(body)
    if visibility == "workspace":
        return True
    if is_owner(body, viewer, store, **keys):
        return True
    if viewer.roles & set(_names(body.get("editors"))):
        return True
    return visibility == "roles" and bool(viewer.roles & set(_names(body.get("shared_with_roles"))))


def can_edit(body: Mapping[str, Any], viewer: Viewer, store: Any = None, **keys: Any) -> bool:
    """The owner and the holders of an editor role. Not an administrator as such: they
    take ownership first, which leaves a record."""
    if is_owner(body, viewer, store, **keys):
        return True
    return bool(viewer.roles & set(_names(body.get("editors"))))


def _known_roles(store: Any) -> Optional[set]:
    if store is None:
        return None
    from trailgrep.auth.permissions import BUILTIN_ROLES
    known = set(BUILTIN_ROLES)
    for record in store.list_all("roles"):
        known.add(record.body.get("name") or record.id)
    return known


def _roles(value: Any, field: str, known: Optional[set],
           kept: Sequence[str] = ()) -> List[str]:
    """A list of role names, checked. Every name must be a role that exists, except the
    ones in `kept` (the list as stored): a role deleted since then must not stop its
    owner from changing the rest, or from taking the name out."""
    if value is None:
        return []
    if not isinstance(value, (list, tuple)) or len(value) > MAX_ROLES or not all(
            isinstance(item, str) and item.strip() for item in value):
        raise ValidationError("%s must be a list of at most %d role names" % (field, MAX_ROLES),
                              field=field)
    names = sorted(set(item.strip() for item in value))
    if known is not None:
        missing = [name for name in names if name not in known and name not in kept]
        if missing:
            raise ValidationError(
                "%s names a role that does not exist: %s. The roles are: %s."
                % (field, missing[0], ", ".join(sorted(known))), field=field)
    return names


def clean(body: Mapping[str, Any], base: Optional[Mapping[str, Any]] = None,
          store: Any = None, default: str = DEFAULT) -> Dict[str, Any]:
    """The three sharing fields from a request body, checked. A key the body leaves out
    keeps the value in `base` (the stored body), or the default for something new."""
    base = base or {}

    def pick(key: str, fallback: Any) -> Any:
        return body[key] if key in body and body[key] is not None else base.get(key, fallback)

    visibility = pick("visibility", None)
    if visibility is None:
        visibility = visibility_of(base) if base else default
    if visibility not in VISIBILITIES:
        raise ValidationError("visibility must be one of: %s" % ", ".join(VISIBILITIES),
                              field="visibility")
    known = _known_roles(store)
    shared = _roles(pick("shared_with_roles", []), "shared_with_roles", known,
                    _names(base.get("shared_with_roles")))
    editors = _roles(pick("editors", []), "editors", known, _names(base.get("editors")))
    if visibility == "roles" and not shared:
        raise ValidationError(
            "visibility is roles, so shared_with_roles must name at least one role that "
            "may see this", field="shared_with_roles")
    if visibility != "roles":
        shared = []          # the list only means something for `roles`
    return {"visibility": visibility, "shared_with_roles": shared, "editors": editors}


def changed(old: Mapping[str, Any], new: Mapping[str, Any]) -> bool:
    """True when `new` shares differently from `old`."""
    return visibility_of(old) != visibility_of(new) \
        or sorted(_names(old.get("shared_with_roles"))) != sorted(_names(new.get("shared_with_roles"))) \
        or sorted(_names(old.get("editors"))) != sorted(_names(new.get("editors")))


def shown(body: Mapping[str, Any], viewer: Optional[Viewer] = None, store: Any = None,
          **keys: Any) -> Dict[str, Any]:
    """The sharing fields as the API shows them, with what this viewer may do."""
    out = {"visibility": visibility_of(body),
           "shared_with_roles": _names(body.get("shared_with_roles")),
           "editors": _names(body.get("editors"))}  # type: Dict[str, Any]
    if viewer is not None:
        out["is_owner"] = is_owner(body, viewer, store, **keys) and not viewer.system
        # what the caller can do now: an editor role without the write permission cannot
        out["can_edit"] = can_edit(body, viewer, store, **keys) and viewer.writes
    return out


def refuse_edit(what: str, body: Mapping[str, Any], action: str = "change") -> NotOwner:
    """The 403 for a caller who can see this and may not change it."""
    owner = body.get("owner_name") or body.get("owner") or "its owner"
    if not isinstance(owner, str) or owner.startswith("usr_"):
        owner = "its owner"
    if action == "change":
        first = "Only %s, who owns this %s, and holders of a role listed as its editors " \
                "can change it." % (owner, what)
    else:
        first = "Only %s, who owns this %s, can %s it." % (owner, what, action)
    return NotOwner(first + " Take ownership of it first, or make a copy of your own.",
                    owner=owner if owner != "its owner" else None)
