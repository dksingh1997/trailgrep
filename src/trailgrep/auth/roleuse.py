"""Where the name of a role is written, and how a name is kept from outliving its role.

    uses = RoleUse(access)
    with store.transaction():
        found = uses.holders("night-shift")          # [] when nothing gives the role
        if not found:
            uses.forget("night-shift", actor, "the role night-shift was deleted")
            store.delete("roles", "night-shift", actor=actor)

A role is held by name, and the name is the role's id. These records carry role names:

    users            roles           given by an administrator, to a person or a service
                                     account
    users            sso_roles       what a single sign-on connection gave at the last
                                     sign-in
    users            scim_roles      values the identity provider sends. A value gives
                                     the role the `role_map` of the setting `scim` maps
                                     it to, else the role named `scim:<value>`
    groups           roles           held by every member
    api_keys         roles           the roles of its owner that the key carries
    sso_connections  default_roles, group_role_map, role_mappings
    settings         scim            role_map

A name that stayed behind when its role was deleted would give nothing, until someone
created a role with that name: then everything that still carried the name would hold
the new role, which nobody gave it. Two rules prevent that. Both read what is stored
now, so both belong in the store transaction that deletes or creates the role.

- `holders`: what still gives the role. While there is any, the role is not deleted.
- `forget`: takes the name off every account, group and API key that carries it and
  gets nothing from it. The deletion of a role does this, so that no name stays; the
  creation of a role does it again, so that a new role starts with nobody holding it,
  whatever an older version, a restored backup or a direct write to the store left.

The role mapping of a single sign-on connection and of SCIM is not a holder that can
be cleaned up: it is an instruction an administrator wrote. `holders` counts it, so a
role a mapping names is not deleted. A mapping may name a role that does not exist
(yet); it gives nothing until a role of that name is created.
"""

from typing import Any, Dict, List, Mapping, Optional, Set

from .permissions import builtin_role
from .rbac import is_service

#: The kinds `holders` reports, in the order they are listed, with how each is called
#: in a sentence: one, several.
KINDS = (
    ("user", "user", "users"),
    ("service_account", "service account", "service accounts"),
    ("group", "group", "groups"),
    ("sso_connection", "single sign-on connection", "single sign-on connections"),
    ("sso_user", "user through single sign-on", "users through single sign-on"),
    ("scim_mapping", "SCIM role mapping", "SCIM role mappings"),
    ("scim_user", "user through a SCIM role", "users through a SCIM role"),
    ("api_key", "API key", "API keys"),
)
#: How many names of one kind an answer carries; the count is always the whole number.
MAX_NAMES = 10


def _strings(value: Any) -> List[str]:
    return [item for item in value if isinstance(item, str)] \
        if isinstance(value, (list, tuple)) else []


def connection_roles(connection: Mapping[str, Any]) -> Set[str]:
    """Every role name a single sign-on connection can give."""
    names = set(_strings(connection.get("default_roles")))
    mapping = connection.get("group_role_map")
    if isinstance(mapping, Mapping):
        for roles in mapping.values():
            names.update(_strings(roles))
    for entry in connection.get("role_mappings") or []:
        if isinstance(entry, Mapping):
            names.update(_strings(entry.get("roles")))
    return names


def describe(found: List[Dict[str, Any]]) -> str:
    """`holders` in a sentence: "2 users (ann, bob), 1 API key (pipeline of ann)"."""
    words = {kind: (one, many) for kind, one, many in KINDS}
    parts = []
    for entry in found:
        one, many = words[entry["kind"]]
        shown = entry["names"][:5]
        more = entry["count"] - len(shown)
        parts.append("%d %s (%s%s)" % (
            entry["count"], one if entry["count"] == 1 else many,
            ", ".join(str(item) for item in shown), " and %d more" % more if more else ""))
    return ", ".join(parts)


class RoleUse:
    """What carries the name of a role, read from the store of `access`."""

    def __init__(self, access: Any):
        self.access = access
        self.store = access.store

    def _role_map(self) -> Dict[str, Any]:
        scim = self.store.get_setting("scim", None)
        role_map = scim.get("role_map") if isinstance(scim, Mapping) else None
        return dict(role_map) if isinstance(role_map, Mapping) else {}

    def holders(self, name: str) -> List[Dict[str, Any]]:
        """What gives the role now: `[{"kind", "count", "names"}]`, a kind that has
        none left out. The kinds:

        - `user`, `service_account`: it is among the roles an administrator gave them;
        - `group`: the group has it, so every member does;
        - `sso_connection`: the connection names it in `default_roles`,
          `group_role_map` or `role_mappings`. `sso_user`: who holds it from their
          last sign-in, counted while a connection names it. Once none does, what is
          left on those users is nothing a sign-in would give again, and `forget`
          removes it;
        - `scim_mapping`: a value the `role_map` of the setting `scim` maps to it.
          `scim_user`: who holds it through a value their identity provider sends;
        - `api_key`: a key that carries it and whose owner holds it in one of the
          ways above. A key whose owner does not gets nothing from the name, and
          `forget` removes it.
        """
        found = {kind: [] for kind, _, _ in KINDS}  # type: Dict[str, List[str]]
        role_map = self._role_map()
        connections = [record for record in self.store.list_all("sso_connections")
                       if name in connection_roles(record.body)]
        found["sso_connection"] = [str(record.body.get("name") or record.id)
                                   for record in connections]
        found["scim_mapping"] = sorted(str(value) for value, mapped in role_map.items()
                                       if mapped == name)
        holding = set()  # type: Set[str]
        through_groups = set()  # type: Set[str]
        for group in self.store.list_all("groups"):
            if name in _strings(group.body.get("roles")):
                found["group"].append(str(group.body.get("name") or group.id))
                through_groups.update(_strings(group.body.get("members")))
        users = {}  # type: Dict[str, str]
        for record in self.store.list_all("users"):
            body = record.body
            label = users[record.id] = str(body.get("username") or record.id)
            held = record.id in through_groups
            if name in _strings(body.get("roles")):
                found["service_account" if is_service(body) else "user"].append(label)
                held = True
            if connections and name in _strings(body.get("sso_roles")):
                found["sso_user"].append(label)
                held = True
            if any(self._scim_gives(value, role_map, name)
                   for value in _strings(body.get("scim_roles"))):
                found["scim_user"].append(label)
                held = True
            if held:
                holding.add(record.id)
        for key in self.store.list_all("api_keys"):
            if name in _strings(key.body.get("roles")) and key.body.get("user_id") in holding:
                found["api_key"].append("%s of %s" % (key.body.get("name") or key.id,
                                                      users[key.body["user_id"]]))
        return [{"kind": kind, "count": len(found[kind]), "names": found[kind][:MAX_NAMES]}
                for kind, _, _ in KINDS if found[kind]]

    @staticmethod
    def _scim_gives(value: str, role_map: Mapping[str, Any], name: str) -> bool:
        """`AccessControl._scim_role`, asked for one role that exists."""
        mapped = role_map.get(value)
        if isinstance(mapped, str):
            return mapped == name
        return "scim:%s" % value == name

    def forget(self, name: str, actor: Any = None,
               reason: Optional[str] = None) -> Dict[str, int]:
        """Take the name off every user, service account, group and API key that
        carries it: `roles` and `sso_roles` of users, `roles` of groups and of keys.
        Returns how many records of each kind were changed. Each change is a store
        change of its own, with its audit event; `reason` goes into the event.

        Only for a name that gives nothing at this moment: a role that `holders`
        found nothing for and that is being deleted, or one that is being created.
        The name of a built-in role is never taken off anything."""
        if builtin_role(name) is not None:
            return {}
        detail = {"reason": reason} if reason else None
        changed = {}  # type: Dict[str, int]

        def take(kind: str, record: Any, fields: List[str]) -> None:
            def change(body: Dict[str, Any]) -> None:
                for field in fields:
                    body[field] = [item for item in body.get(field) or [] if item != name]
            self.store.mutate(kind, record.id, change, actor=actor, detail=detail)
            changed[kind] = changed.get(kind, 0) + 1

        for record in self.store.list_all("users"):
            fields = [field for field in ("roles", "sso_roles")
                      if name in _strings(record.body.get(field))]
            if fields:
                take("users", record, fields)
        for record in self.store.list_all("groups"):
            if name in _strings(record.body.get("roles")):
                take("groups", record, ["roles"])
        for record in self.store.list_all("api_keys"):
            # A key whose owner is gone can never act again, and the store would not
            # take a change of it: it is left as it is.
            if name in _strings(record.body.get("roles")) \
                    and self.store.exists("users", record.body.get("user_id")):
                take("api_keys", record, ["roles"])
        return changed


__all__ = ["RoleUse", "KINDS", "MAX_NAMES", "connection_roles", "describe"]
