"""Credentials that came out of a backup and wait for an administrator.

    refused = restorehold.refusal(store, "api_keys", record.id, "API key")
    if refused is not None:
        raise refused                       # 401 `credentials_held`

`trailgrep restore` into a data directory that holds no store has nothing to compare
the backup with: nothing says which key was revoked and which user was removed since
the backup was written. So the credentials of the backup are held until an
administrator has looked through them and releases them
(`trailgrep.server.restoreaccess`, which keeps the hold in the store, says what is
held and why, and ends it).

Everything in this package that lets somebody in asks here first, at the place where
it would say yes: an API key that is the right one (`ApiKeys.authenticate`), a password
that is the right one (`Auth.login`), a session that is to start or to be used
(`Sessions.create`, `Sessions.authenticate`), a single sign-on connection and the
account a sign-in through it ends at (`SingleSignOn`), a SCIM token (`Scim`). The
question is asked of the store at every use, so the answer is the same in every
process on one data directory, and a release is in force everywhere at once.

The one who is refused presented the credential itself, so they are told why and what
ends it, with a code of their own: nobody mistakes a held key for a wrong one and makes
a new one. The refusal is recorded like every other refused sign-in.

`trailgrep.server.restoreaccess` is loaded when the first credential is checked, not
with this package: it is the server's record of its restores, and this package is used
without a server too.
"""

from typing import Any, Optional

from .errors import CredentialsHeld

__all__ = ["REASON", "refusal"]

#: The reason the audit event of a refused sign-in carries.
REASON = "held since a restore"


def refusal(store: Any, kind: str, ident: Any, what: str,
            exempt: Optional[str] = None) -> Optional[CredentialsHeld]:
    """None, or the error for the record `ident` of `kind` (`api_keys`, `users`,
    `scim_tokens`, `sso_connections`) that is held since a restore. `what` names the
    credential to its holder (`API key`, `account`). `exempt` is the hash of the API
    key of the environment, which is never held: an empty text when the environment
    gives no key, and left out, the environment of the store is asked. The caller
    records the refusal and raises it."""
    from trailgrep.server import restoreaccess
    found = restoreaccess.held(store, kind, ident, exempt)
    if found is None:
        return None
    return CredentialsHeld(restoreaccess.held_text(found, what), REASON)
