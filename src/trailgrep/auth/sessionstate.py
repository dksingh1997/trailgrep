"""Whether a stored session is still good, as one function.

`Sessions.authenticate` (every request) and `AccessControl.context` (every permission
check, also for a principal obtained earlier) both ask it, so the two cannot disagree.

A session ends when any of these is true:

- it is older than its absolute lifetime;
- no request used it for longer than the idle limit;
- two-step sign-in is needed for its user and the session did not pass it.

The lifetime and the idle limit were written into the session when it started. The
current `session_ttl_seconds` and `session_idle_seconds` are applied as well, whichever
is shorter, so that lowering a timeout also shortens the sessions that are already open.
Raising one does not lengthen them.

Sessions that came from single sign-on are not asked for a second step: the identity
provider did that. For every other session the second step is needed when the workspace
setting `require_mfa` is on or when the user has an authenticator set up.
"""

from typing import Any, Mapping, Optional

EXPIRED = "expired"
IDLE = "idle"
MFA_REQUIRED = "two-step sign-in is required and this session did not pass it"
SSO = "sso"
PASSED = "passed"
NONE = "none"


def expires_at(body: Mapping[str, Any], settings: Mapping[str, Any]) -> float:
    """When the session reaches its absolute lifetime (epoch seconds)."""
    stored = float(body.get("expires_at") or 0)
    started = body.get("started_at")
    if started is None:
        return stored
    return min(stored, float(started) + float(settings["session_ttl_seconds"]))


def idle_seconds(body: Mapping[str, Any], settings: Mapping[str, Any]) -> float:
    return min(float(body.get("idle_seconds") or 0), float(settings["session_idle_seconds"]))


def idle_at(body: Mapping[str, Any], settings: Mapping[str, Any]) -> float:
    """When the session ends if no request uses it again (epoch seconds)."""
    last_seen = float(body.get("last_seen_at") or body.get("started_at") or 0)
    return last_seen + idle_seconds(body, settings)


def passed_mfa(body: Mapping[str, Any]) -> bool:
    """True when the session satisfies two-step sign-in: it passed it, or it came from
    the identity provider."""
    return body.get("via") == SSO or body.get("mfa") == PASSED


def mfa_needed(store: Any, user_id: Any, settings: Mapping[str, Any]) -> bool:
    """True when a password session of this user must have passed the second step."""
    if settings.get("require_mfa"):
        return True
    from .mfa import FACTORS, ensure
    if not isinstance(user_id, str) or not user_id:
        return False
    ensure(store)
    factor = store.get_by_unique(FACTORS, user_id)
    return factor is not None and factor.body.get("confirmed") is True


def problem(store: Any, body: Mapping[str, Any], settings: Mapping[str, Any],
            now: float) -> Optional[str]:
    """Why this session may not be used any more, or None when it may."""
    if expires_at(body, settings) <= now:
        return EXPIRED
    if now > idle_at(body, settings):
        return IDLE
    if not passed_mfa(body) and mfa_needed(store, body.get("user_id"), settings):
        return MFA_REQUIRED
    return None


__all__ = ["EXPIRED", "IDLE", "MFA_REQUIRED", "SSO", "PASSED", "NONE", "expires_at",
           "idle_seconds", "idle_at", "passed_mfa", "mfa_needed", "problem"]
