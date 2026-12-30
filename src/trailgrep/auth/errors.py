"""Errors raised by authentication and authorization.

Like the store's errors, each has a `code` and an HTTP `status`. Messages meant for the
caller never say which part of a credential was wrong.
"""

from typing import Any, Dict, Optional


class AuthError(Exception):
    code = "auth_error"
    status = 400

    def __init__(self, message: str, **details: Any):
        super().__init__(message)
        self.message = message
        self.details = details

    def to_dict(self) -> Dict[str, Any]:
        error = {"code": self.code, "message": self.message}  # type: Dict[str, Any]
        for name, value in self.details.items():
            if value is not None:
                error[name] = value
        return {"error": error}


class Unauthenticated(AuthError):
    """No valid credential: wrong password, unknown or expired key or session."""

    code = "unauthenticated"
    status = 401


class AccountLocked(Unauthenticated):
    """Too many failed sign-ins. `retry_after` is in seconds."""

    code = "account_locked"
    status = 429

    def __init__(self, message: str, retry_after: Optional[int] = None):
        super().__init__(message, retry_after=retry_after)
        self.retry_after = retry_after


class CredentialsHeld(Unauthenticated):
    """The credential is the right one and does not sign in yet: it came out of a backup
    that was restored into a data directory without a store to compare with, and no
    administrator has released the credentials of that backup
    (`trailgrep.auth.restorehold`). The message says so and how they are released; it
    is given only to someone who presented the credential itself."""

    code = "credentials_held"

    def __init__(self, message: str, reason: str = "held since a restore"):
        super().__init__(message)
        self.reason = reason


class Forbidden(AuthError):
    """The principal is known but lacks the permission."""

    code = "forbidden"
    status = 403

    def __init__(self, message: str, permission: Optional[str] = None,
                 reason: Optional[str] = None):
        super().__init__(message, permission=permission)
        self.permission = permission
        self.reason = reason or message


class UnknownPermission(Forbidden):
    """The permission asked for is not in the catalogue. Always a denial."""

    code = "unknown_permission"


class CsrfError(Forbidden):
    """A cookie-authenticated write arrived without a valid CSRF token."""

    code = "csrf_failed"


class GrantExceedsOwn(Forbidden):
    """Someone tried to hand out a permission or data they do not hold themselves: a
    role with more permissions, a key or an account with a wider data scope."""

    code = "grant_exceeds_own_rights"


class KeyAddressNotAllowed(Forbidden):
    """A valid API key was used from an address outside its `allowed_cidrs`."""

    code = "api_key_address_not_allowed"


class ServiceAccountSignIn(Forbidden):
    """Something tried to give a service account a password, a session or a link to
    single sign-on. A service account acts through API keys only."""

    code = "service_account"


class LastAdministrator(AuthError):
    """A change was refused because the workspace would be left without what it must
    keep. `lost` says what: `administrator` (an account with the `admin` role that
    somebody can act as), `person` (a person among those accounts) or `setup` (somebody
    who can sign in, without whom first-run setup would open again). The change was
    undone; `FirstRun.loss` and `FirstRun.keeping` say when each applies."""

    code = "last_admin"
    status = 409

    def __init__(self, message: str, lost: str = "administrator"):
        super().__init__(message)
        self.lost = lost


class WeakPassword(AuthError):
    """The password does not meet the policy; the message says what to fix. `field`
    names the request field that carried it, so a form can show the message there:
    `password`, or `new_password` when someone changes their own."""

    code = "weak_password"
    status = 400

    def __init__(self, message: str, field: str = "password"):
        super().__init__(message, field=field)
        self.field = field


class MfaRequired(AuthError):
    """The password was right, and a second step must follow before there is a session.

    `code` is `mfa_required` (send the code from the authenticator app) or
    `mfa_enrollment_required` (the workspace requires two-step sign-in and this account
    has not set it up yet). `token` is the half-session that the second step presents;
    it travels in an `HttpOnly` cookie and is never part of the error body.
    """

    code = "mfa_required"
    status = 403

    def __init__(self, message: str, token: str, purpose: str = "verify",
                 expires_in: Optional[int] = None):
        methods = ["totp", "recovery_code"] if purpose == "verify" else ["totp"]
        super().__init__(message, expires_in=expires_in, methods=methods)
        self.token = token
        self.purpose = purpose
        self.expires_in = expires_in
        if purpose != "verify":
            self.code = "mfa_enrollment_required"


class MfaUnavailable(AuthError):
    """Two-step sign-in cannot be used on this server as it is set up."""

    code = "mfa_unavailable"
    status = 503


class TokenError(Unauthenticated):
    """An ID token failed validation. `reason` is a short machine-readable cause."""

    code = "invalid_token"

    def __init__(self, message: str, reason: str = "invalid"):
        super().__init__(message, reason=reason)
        self.reason = reason


class SsoError(AuthError):
    """A single sign-on step failed (configuration, state, provider response)."""

    code = "sso_error"
    status = 400

    def __init__(self, message: str, reason: str = "sso_failed", status: Optional[int] = None):
        super().__init__(message, reason=reason)
        self.reason = reason
        if status is not None:
            self.status = status
