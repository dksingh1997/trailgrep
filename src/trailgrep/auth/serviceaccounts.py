"""Service accounts: identities for programs.

    accounts = auth.service_accounts
    record = accounts.create("ci-deploy", roles=["detection_engineer"], actor=principal,
                             description="Ships rules from the pipeline",
                             scope={"indexes": ["prod-*"]})
    key, key_record = accounts.create_key(record.id, "pipeline", actor=principal)

A service account is a `users` record of type `service`, so everything that works on a
user id works on it: roles, API keys, the audit log. The account that
`TRAILGREP_ADMIN_API_KEY` creates at first start is one, and so is any user made earlier
with `type: service`; they show up here as they are, with nothing to migrate.

What sets a service account apart from a person:

- It never signs in. It has no password, no second step and no session, and single
  sign-on will not adopt it. `trailgrep.auth` refuses each of those where it would happen,
  not only here.
- It acts through API keys. A key remembers who made it, and that person is who the key
  leads back to: for the playbook rule that nobody approves their own run, a key of a
  service account counts as its maker.
- It may carry a narrower data scope than its roles give (`scope`): index patterns, a
  restriction filter, masked fields. The scope only takes away.
- It does not count as someone who can sign in, so it never ends first-run setup.

Whoever creates or changes one can give it only what they hold themselves
(`trailgrep.auth.grants`).

Turning an account off (`enabled: false`) stops all its keys at once and keeps them, so
turning it on again brings them back. Deleting it deletes the keys.
"""

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.store import NotFoundError, ValidationError
from trailgrep.store.errors import VersionConflictError

from .errors import GrantExceedsOwn
from .permissions import role_problem
from .rbac import USER, Access, Principal, account_scope, is_service
from .scope import DataScope

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
SCOPE_KEYS = ("indexes", "restriction_filter", "masked_fields")
MAX_DESCRIPTION = 500


def clean_scope(value: Any) -> Optional[Dict[str, Any]]:
    """A narrower data scope as it is stored, or None for "no narrower scope". Raises
    ValidationError naming the faulty part."""
    if value is None or value == {}:
        return None
    if not isinstance(value, Mapping):
        raise ValidationError("scope must be an object with any of: %s"
                              % ", ".join(SCOPE_KEYS), field="scope")
    for key in value:
        if key not in SCOPE_KEYS:
            raise ValidationError("%s is not a part of a scope; the parts are %s"
                                  % (key, ", ".join(SCOPE_KEYS)), field="scope.%s" % key)
    cleaned = {}  # type: Dict[str, Any]
    for key in SCOPE_KEYS:
        item = value.get(key)
        if item is None or item == "" or (key == "masked_fields" and item == []):
            continue
        cleaned[key] = list(item) if isinstance(item, (list, tuple)) else item
    # The parts follow the rules of a role's data scope, so the same check serves.
    problem = role_problem(dict(cleaned, name="service-account-scope"))
    if problem:
        raise ValidationError(problem[1], field="scope.%s" % problem[0])
    return cleaned or None


class ServiceAccounts:
    def __init__(self, auth: Any):
        self.auth = auth
        self.store = auth.store

    # --- reading -----------------------------------------------------------------------

    def list(self) -> List[Any]:
        """Every service account, oldest first."""
        return self.store.list_all("users", {"type": "service"})

    def get(self, ident: Any) -> Any:
        """One service account by id. A person's id is not found here."""
        record = self.store.find("users", ident) if isinstance(ident, str) else None
        if record is None or not is_service(record.body):
            raise NotFoundError("service account %r does not exist" % (ident,))
        return record

    def keys(self, ident: str) -> List[Any]:
        return self.auth.keys.list_for(self.get(ident).id)

    def rights(self, record: Any) -> Access:
        """What the account's roles and scope come to, whether or not it is enabled."""
        access = self.auth.access
        names = access.user_role_names(record.body, record.id)
        roles = [role for role in (access.role(name) for name in names) if role is not None]
        return Access(Principal(USER, user_id=record.id), True, roles,
                      narrow=account_scope(record.body))

    def view(self, record: Any, names: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
        """A service account as the API shows it."""
        body = record.body
        keys = self.auth.keys.list_for(record.id)
        used = sorted((str(key.body["last_used_at"]), key.body.get("last_used_ip"))
                      for key in keys if key.body.get("last_used_at"))
        last = used[-1] if used else (None, None)
        maker = body.get("created_by_user_id") or record.created_by
        shown = (names or {}).get(maker) if maker else None
        if shown is None and isinstance(maker, str) and maker.startswith("usr_"):
            person = self.store.find("users", maker)
            if person is not None:
                shown = person.body.get("email") or person.body.get("username")
        rights = self.rights(record)
        return {
            "id": record.id, "name": body.get("username"),
            "description": body.get("description") or "",
            "roles": list(body.get("roles") or []),
            "scope": dict(body["scope"]) if isinstance(body.get("scope"), dict) else None,
            "enabled": body.get("active") is not False,
            "created_by": shown or maker, "created_by_id": maker,
            "created_at": record.created_at, "updated_at": record.updated_at,
            "version": record.version,
            "last_used_at": last[0], "last_used_from": last[1],
            "key_count": len(keys),
            "permissions": sorted(rights.permissions),
            "data_scope": (rights.scope if rights.scope else DataScope([])).to_dict(),
        }

    # --- writing -----------------------------------------------------------------------

    @staticmethod
    def _name(name: Any) -> str:
        if not isinstance(name, str) or not NAME.match(name.strip()):
            raise ValidationError(
                "a service account needs a name of 1 to 64 letters, digits, dots, dashes "
                "or underscores, starting with a letter or digit (for example ci-deploy)",
                field="name")
        return name.strip()

    @staticmethod
    def _description(text: Any) -> Optional[str]:
        if text is None or text == "":
            return None
        if not isinstance(text, str) or len(text) > MAX_DESCRIPTION:
            raise ValidationError("description must be text of at most %d characters"
                                  % MAX_DESCRIPTION, field="description")
        return text

    @staticmethod
    def _roles(roles: Any) -> List[str]:
        if not isinstance(roles, (list, tuple)) \
                or not all(isinstance(item, str) and item for item in roles):
            raise ValidationError("roles must be a list of role names", field="roles")
        return list(dict.fromkeys(roles))

    @staticmethod
    def _enabled(value: Any, default: bool) -> bool:
        if value is None:
            return default
        if not isinstance(value, bool):
            raise ValidationError("enabled must be true or false", field="enabled")
        return value

    def create(self, name: Any, roles: Sequence[str] = (), actor: Any = None,
               description: Any = None, scope: Any = None, enabled: Any = None) -> Any:
        """Create a service account. The roles and the scope must be within what the
        creator holds; `Auth.create_user` checks that."""
        from .apikeys import ApiKeys
        fields = {"type": "service", "description": self._description(description),
                  "scope": clean_scope(scope),
                  "created_by_user_id": ApiKeys._acting_user(actor)}  # type: Dict[str, Any]
        if self._enabled(enabled, True) is False:
            fields["active"] = False
        return self.auth.create_user(self._name(name), None, self._roles(roles), actor,
                                     **fields)

    def update(self, ident: str, changes: Mapping[str, Any], actor: Any = None,
               version: Optional[int] = None) -> Any:
        """Replace what can be changed: `roles` (required), `description` and `scope`
        (left out: cleared), `enabled` (left out: kept). The name cannot change.

        The ceiling is checked on the result as a whole when the roles or the scope
        change: widening the scope under roles the caller could not grant is as much a
        grant as adding a role.

        The account is read, the change is decided and the account is written in one
        store transaction. What is "kept" and what counts as "changed" is taken from
        the account as it is at the moment of the write: an account that was turned off
        a moment ago stays off, and roles or a scope that were taken away a moment ago
        are a grant again, with the ceiling over them. The roles are looked up in the
        same transaction, so none of them can be deleted in between."""
        refused = None  # type: Optional[GrantExceedsOwn]
        updated = None  # type: Any
        with self.store.transaction():
            try:
                updated = self._update(ident, changes, actor, version)
            except GrantExceedsOwn as err:
                # Nothing was written but the audit event of the refusal. The
                # transaction ends here without an error, so that the event stays.
                refused = err
        if refused is not None:
            raise refused
        return updated

    def _update(self, ident: str, changes: Mapping[str, Any], actor: Any,
                version: Optional[int]) -> Any:
        """`update`, inside its transaction: every read here is of what is stored now."""
        record = self.get(ident)
        if "name" in changes and changes["name"] != record.body.get("username"):
            raise ValidationError("a service account cannot be renamed, because its name "
                                  "is what the audit log shows; create a new one",
                                  field="name")
        if "roles" not in changes:
            raise ValidationError("roles is required: send the full list the account "
                                  "should hold", field="roles")
        roles = self.auth._check_roles(self._roles(changes["roles"]))
        scope = clean_scope(changes.get("scope"))
        description = self._description(changes.get("description"))
        enabled = self._enabled(changes.get("enabled"), record.body.get("active") is not False)
        old_roles = list(record.body.get("roles") or [])
        old_scope = account_scope(record.body)
        if roles != old_roles or scope != old_scope:
            wider = scope != old_scope
            asked = roles if wider else [name for name in roles if name not in old_roles]
            self.auth.ceiling.check_role_names(
                actor, asked, "give the service account %s the roles %s%s"
                % (record.body.get("username"), ", ".join(asked),
                   " with this scope" if wider else ""),
                scope, {"kind": "users", "id": record.id})

        def change(body: Dict[str, Any]) -> None:
            body["roles"] = roles
            body["active"] = enabled
            for key, value in (("description", description), ("scope", scope)):
                if value is None:
                    body.pop(key, None)
                else:
                    body[key] = value

        if version is not None:
            current = record.version
            if isinstance(version, bool) or not isinstance(version, int):
                raise ValidationError("version must be an integer", field="version")
            if version != current:
                raise VersionConflictError(
                    "service account %s was changed by someone else: you sent version "
                    "%d, the current version is %d; read it again and retry"
                    % (record.id, version, current), expected=version, actual=current)
        updated = self.store.mutate("users", record.id, change, actor=actor)
        if not enabled:
            self.auth.mfa.end_challenges(record.id)
        return updated

    def delete(self, ident: str, actor: Any = None) -> None:
        """Delete the account and every key it has."""
        self.auth.delete_user(self.get(ident).id, actor)

    # --- keys --------------------------------------------------------------------------

    def create_key(self, ident: str, name: str, actor: Any = None,
                   **options: Any) -> Tuple[str, Any]:
        """A new key for the account. Returns (key, record); the key is shown only
        here. Options: roles, expires_at, expires_in_days, allowed_cidrs."""
        return self.auth.keys.create(self.get(ident).id, name, actor=actor, **options)

    def key(self, ident: str, key_id: Any) -> Any:
        """One key of the account. A key of anyone else is not found here."""
        account = self.get(ident)
        record = self.store.find("api_keys", key_id) if isinstance(key_id, str) else None
        if record is None or record.body.get("user_id") != account.id:
            raise NotFoundError("this service account has no key %r" % (key_id,))
        return record

    def revoke_key(self, ident: str, key_id: Any, actor: Any = None) -> bool:
        return self.auth.keys.revoke(self.key(ident, key_id).id, actor)


__all__ = ["ServiceAccounts", "clean_scope", "NAME", "SCOPE_KEYS"]
