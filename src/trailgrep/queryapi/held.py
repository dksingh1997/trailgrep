"""The data scope an answer was read under, for answers that are kept.

Rows that the server keeps for a caller (the rows of a query job, a result an agent pages
through) were read under the caller's data scope of that moment: the indexes their roles
open, the filters that restrict them and the fields that are hidden. A caller's roles can
change while the rows are kept. Rows read before the change may hold events of an index
that is closed now, or a field that is hidden now, so a kept answer is shown again only
while the caller's scope is still the one it was read under.

    access, mark = current(app, principal)  # to read: run the query under `access`
    mark = scope_mark(app, principal)       # to show: None when the account is not active

A mark is a short text. Two marks are equal exactly when the two scopes have the same
rules. Role names are left out: a role that was renamed, or two roles that say the
same, change nothing. Any other change makes a different mark, also one that only
widens the scope: the kept rows are then not what the query would return now, and the
caller is told to run it again.

Whoever keeps rows reads the caller's rights once with `current`, runs the query under
exactly that `access` (`App.query(principal, ..., access=access)`) and keeps the mark
with the rows. The mark is then the scope the rows were read under, not one that was
looked up a moment before or after.
"""

import hashlib
import json
from typing import Any, Optional, Tuple

__all__ = ["current", "scope_mark", "mark_of", "scope_text", "NO_CONTROL"]

#: The mark for an app that has no access control (a stand-in in a test): it applies no
#: scope to a query either, so there is nothing a kept answer could outlive.
NO_CONTROL = "scope:none"


def scope_text(scope: Any) -> Optional[str]:
    """The rules of a data scope (`trailgrep.auth.DataScope`) as one text: for each grant
    its index patterns, the built-in indexes its permissions open, its restriction filter
    and its masked fields. Grants are sorted and a rule that is there twice counts once.
    None when the scope cannot be read."""
    try:
        rules = set()
        for grant in scope.grants:
            rules.add(json.dumps([
                sorted(str(name) for name in grant.indexes or ()),
                sorted(str(name) for name in grant.system_indexes or ()),
                grant.restriction_filter or "",
                sorted(str(name) for name in grant.masked_fields or ()),
            ], separators=(",", ":")))
    except Exception:  # noqa: BLE001 - a scope that cannot be read equals no other
        return None
    return "\n".join(sorted(rules))


def digest(scope: Any) -> Optional[str]:
    """`scope_text` as a short mark, or None when the scope cannot be read."""
    text = scope_text(scope)
    if text is None:
        return None
    return "scope:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def mark_of(access: Any) -> Optional[str]:
    """The mark of the data scope of an `Access` (`trailgrep.auth.Access`). None when the
    account, its session or its API key is not active, or when the scope cannot be read."""
    if not getattr(access, "live", True):
        return None
    return digest(getattr(access, "scope", None))


def current(app: Any, principal: Any) -> Tuple[Any, Optional[str]]:
    """The principal's rights as the store has them now, and the mark of their data
    scope: `(access, mark)`. For an app that has no access control `(None, NO_CONTROL)`.

    The app's own access control is asked, never an `access` that came with a request:
    whoever keeps rows and whoever reads them must compare the same thing."""
    control = getattr(app, "access", None)
    context = getattr(control, "context", None)
    if not callable(context):
        return None, NO_CONTROL
    access = context(principal)
    return access, mark_of(access)


def scope_mark(app: Any, principal: Any) -> Optional[str]:
    """The mark of the principal's data scope as the store has it now. None when the
    account, its session or its API key is not active, or when the scope cannot be read:
    None is equal to no mark, so nothing kept is shown to such a caller."""
    return current(app, principal)[1]
