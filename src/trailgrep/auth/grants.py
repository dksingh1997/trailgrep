"""The grant ceiling: nobody hands out more than they hold themselves.

    auth.ceiling.check_role_names(principal, ["analyst"], "give this user the role analyst")
    auth.ceiling.check(principal, [role_body], "create this role")

Without it, a permission to manage users, roles or keys is every permission: its holder
could write a role with `*`, give it to themselves, mint a key in an administrator's
name, or set an administrator's password. With it, each of those is refused unless the
caller already holds everything the grant would give.

What "holds" means:

- Permissions: every permission the role gives is one the caller has.
- Data: for each index pattern of the role, the caller's own roles cover that whole
  pattern, and at least as openly. If the caller reads those indexes through a
  restriction filter, the grant must carry one of the same filters; if the caller has
  fields masked there, the grant must mask at least the same fields. The comparison is
  on the text of patterns, filters and globs, so it is strict: a grant that is narrower
  in a way this cannot see is refused, never the other way round.

Who is bound: a person's session and an API key. The server itself, the bootstrap from
`TRAILGREP_ADMIN_API_KEY`, the command line on the server's own machine, single sign-on and
SCIM are not: they are how rights enter the system in the first place.

An administrator (`*` on every index, no filter, no mask) passes every check.

A refusal is written to the audit log with what was asked and why, before the error is
raised. A request that reads, decides and writes in one store transaction would take
that event back with everything else it wrote, so it runs in `deciding(store)` (or
`ceiling.deciding()`, which is the same) instead of a plain transaction: the refusal
undoes what the request wrote and stays in the log.
"""

from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence

from .errors import Forbidden, GrantExceedsOwn
from .globs import index_pattern_covers
from .permissions import expand
from .rbac import API_KEY, USER, Principal
from .scope import Grant, _combine, narrowed


def _outside(role: Mapping[str, Any], narrow: Any, held: Sequence[Grant]) -> Optional[str]:
    """Why a role's data scope is not inside what `held` grants cover, or None."""
    own = role.get("restriction_filter") or None
    parts = [own] if own else []  # type: List[str]
    if isinstance(narrow, dict) and narrow.get("restriction_filter"):
        parts.append(narrow["restriction_filter"])
    grant = narrowed(Grant(str(role.get("name")), role.get("indexes") or (), own,
                           role.get("masked_fields") or ()), narrow)
    for pattern in grant.indexes:
        covering = [item for item in held
                    if any(index_pattern_covers(wide, pattern) for wide in item.indexes)]
        if not covering:
            return "the indexes %s are outside your own data scope" % pattern
        filters, mask_sets = _combine(covering)
        if filters and not any(part in filters for part in parts):
            return ("you read the indexes %s through a restriction filter, and this would "
                    "not carry it" % pattern)
        if mask_sets and not any(set(globs) <= set(grant.masked_fields)
                                 for globs in mask_sets):
            return ("some fields of the indexes %s are masked for you, and this would "
                    "show them" % pattern)
    return None


@contextmanager
def deciding(store: Any) -> Iterator[None]:
    """One store transaction for a block that reads, decides and writes, and that may
    refuse part of the way with an audit event of the refusal.

    A refusal has to undo everything the block wrote and has to stay in the audit
    log. A plain `store.transaction()` cannot do both: it takes the event of the
    refusal back with the rest. Here the block runs in a transaction of its own
    inside the one that holds the write lock. A refusal undoes the inner one; its
    event is written again into the outer one, which is committed; then the
    refusal is raised to the caller. So the event is there exactly once, in the
    same commit that ends the turn of the request, and nothing else is.

    The refusals that are kept are the ones that carry their event: a `Forbidden`
    with `audit = (actor, target, detail)`, as the ceiling raises it
    (`GrantCeiling.check`) and as the making of an API key does. Every other error
    undoes everything, as it does in `store.transaction()`. This may be used inside
    another `deciding`; inside a plain transaction the event lasts only if that
    transaction is committed."""
    refused = None  # type: Optional[Forbidden]
    with store.transaction():
        try:
            with store.transaction():
                yield
        except Forbidden as err:
            event = getattr(err, "audit", None)
            if event is None:
                raise
            refused = err
            store.record_audit(event[0], "access.denied", event[1], "denied", event[2])
    if refused is not None:
        raise refused


class GrantCeiling:
    def __init__(self, access: Any):
        self.access = access
        self.store = access.store

    @staticmethod
    def bound(actor: Any) -> bool:
        """True when the ceiling applies to this actor."""
        return isinstance(actor, Principal) and actor.kind in (USER, API_KEY)

    def problem(self, actor: Any, roles: Sequence[Mapping[str, Any]],
                narrow: Any = None) -> Optional[Dict[str, Any]]:
        """What in these role bodies the actor does not hold, or None. `narrow` is the
        narrower scope of the service account the roles are for, when there is one."""
        if not self.bound(actor):
            return None
        held = self.access.context(actor)
        if not held.live:
            return {"reason": held.reason or "the account is not active"}
        for role in roles:
            missing = sorted(expand(role.get("permissions") or []) - held.permissions)
            if missing:
                return {"role": role.get("name"), "permissions": missing,
                        "reason": "it gives permissions you do not hold: %s"
                                  % ", ".join(missing[:8])
                                  + (" and %d more" % (len(missing) - 8)
                                     if len(missing) > 8 else "")}
            why = _outside(role, narrow, held.scope.grants)
            if why:
                return {"role": role.get("name"), "reason": why}
        return None

    def check(self, actor: Any, roles: Sequence[Mapping[str, Any]], what: str,
              narrow: Any = None, target: Any = None) -> None:
        """Raise GrantExceedsOwn, and record the refusal, when the actor would hand out
        more than they hold. `what` finishes the sentence "You cannot ..."."""
        problem = self.problem(actor, roles, narrow)
        if problem is None:
            return
        detail = {"reason": "grant exceeds the caller's own rights", "what": what[:200],
                  "why": problem["reason"][:300]}
        if problem.get("role"):
            detail["role"] = problem["role"]
        if problem.get("permissions"):
            detail["permissions"] = problem["permissions"][:50]
        named = " (role %s)" % problem["role"] if problem.get("role") else ""
        error = GrantExceedsOwn(
            "You cannot %s%s: %s. You can only hand out what you hold yourself; ask an "
            "administrator." % (what, named, problem["reason"]),
            reason="grant exceeds the caller's own rights")
        # The event goes with the error, for `deciding`: it is not part of the answer.
        error.audit = (actor, target, detail)  # type: ignore[attr-defined]
        self.store.record_audit(actor, "access.denied", target, "denied", detail)
        raise error

    @contextmanager
    def deciding(self) -> Iterator[None]:
        """`deciding(store)` on the store of this ceiling: one transaction for a block
        that reads, decides and writes, in which a refusal undoes what the block wrote
        and keeps its audit event."""
        with deciding(self.store):
            yield

    def check_role_change(self, actor: Any, old: Any, new: Mapping[str, Any], what: str,
                          target: Any = None) -> None:
        """For a role that is being edited: checked as a whole when what it grants
        changes, left alone when only its description does."""
        if isinstance(old, Mapping) and all(
                (old.get(field) or None) == (new.get(field) or None)
                for field in ("permissions", "indexes", "restriction_filter",
                              "masked_fields")):
            return
        self.check(actor, [new], what, target=target)

    def check_role_names(self, actor: Any, names: Sequence[str], what: str,
                         narrow: Any = None, target: Any = None) -> None:
        """The same for roles named rather than given. Names that match no role give
        nothing and are skipped."""
        if not self.bound(actor) or not names:
            return
        bodies = [role for role in (self.access.role(name) for name in names)
                  if role is not None]
        self.check(actor, bodies, what, narrow, target)

    def check_account(self, actor: Any, user: Any, what: str) -> None:
        """Refuse to take over an account that holds more than the actor does: setting
        its password, removing its second step. `user` is a user record."""
        if not self.bound(actor) or user is None:
            return
        if actor.kind == USER and actor.user_id == user.id:
            return                  # a person and their own account; a key is still checked
        from .rbac import account_scope
        names = self.access.user_role_names(user.body, user.id)
        self.check_role_names(actor, names, what, account_scope(user.body),
                              {"kind": "users", "id": user.id})


__all__ = ["GrantCeiling", "deciding"]
