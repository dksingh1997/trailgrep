"""Web sessions.

A session token is `pls_` followed by 256 random bits. Only its SHA-256 hash is stored,
so a copy of the database does not let anyone sign in. A session ends when it reaches
its absolute lifetime, when it sits idle too long, when it is revoked, when its user is
disabled or deleted, or when two-step sign-in becomes necessary for its user and the
session did not pass it (see `sessionstate`).

A session remembers how it was started (`via`: `password` or `sso`), whether the second
step was passed (`mfa`: `passed` or `none`), and from where (`ip`, `user_agent`), so a
user can recognise their own sessions in a list and end the ones they do not.
"""

import hashlib
import hmac
import re
import secrets
from typing import Any, Callable, Dict, List, Optional, Tuple

from trailgrep.store import NotFoundError

from . import restorehold
from . import sessionstate
from .errors import ServiceAccountSignIn, Unauthenticated
from .rbac import USER, Principal

TOKEN_PREFIX = "pls_"
_TOKEN = re.compile(r"^pls_[A-Za-z0-9_-]{43}\Z")
TOUCH_INTERVAL = 10.0  # seconds between writes of last_seen_at for one session
_GENERIC = "your session is not valid or has ended; sign in again"
_NEEDS_MFA = ("two-step sign-in is now required for this account; sign in again to "
              "continue")


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Sessions:
    def __init__(self, store: Any, settings: Callable[[], Dict[str, Any]]):
        self.store = store
        self._settings = settings

    def create(self, user_id: str, via: str = "password", ip: Optional[str] = None,
               user_agent: Optional[str] = None, mfa: str = sessionstate.NONE) -> Tuple[str, Any]:
        """Start a session. Returns (token, record). The token is always a new random
        value made here and shown only here; nothing a client sends before signing in
        ever becomes a session token. `mfa` is `passed` when the sign-in included the
        second step. Raises Unauthenticated for a user that does not exist or is
        disabled.

        The look at the user and the write of the session are one store transaction.
        Disabling or deleting a user ends their sessions in a transaction as well, so
        the two take turns: a session is either there to be ended, or is not started."""
        settings = self._settings()
        with self.store.transaction():
            user = self.store.find("users", user_id)
            if user is None or user.body.get("active") is False:
                raise Unauthenticated(_GENERIC)
            if user.body.get("type") == "service":
                # However the sign-in got this far, a service account gets no session.
                raise ServiceAccountSignIn("a service account cannot sign in; it acts "
                                           "through API keys", reason="service account")
            # However the sign-in got this far, an account that is held since a
            # restore gets no session; the release is a transaction too, so the
            # session is started after it or not at all.
            held = restorehold.refusal(self.store, "users", user_id, "account")
            if held is not None:
                raise held
            now = self.store.now()
            token = new_token()
            body = {
                "user_id": user_id, "token_hash": token_hash(token), "via": via,
                "started_at": now, "expires_at": now + settings["session_ttl_seconds"],
                "idle_seconds": settings["session_idle_seconds"], "last_seen_at": now,
                "mfa": sessionstate.PASSED if mfa == sessionstate.PASSED
                else sessionstate.NONE,
            }
            if ip:
                body["ip"] = str(ip)[:64]
            if user_agent:
                body["user_agent"] = str(user_agent)[:300]
            record = self.store.create("sessions", body, actor={
                "id": user_id, "type": "user", "ip": ip, "via": via}, internal=True)
        return token, record

    def authenticate(self, token: Any, ip: Optional[str] = None) -> Principal:
        """The principal behind a session token. Raises Unauthenticated otherwise."""
        if not isinstance(token, str) or not _TOKEN.match(token):
            raise Unauthenticated(_GENERIC)
        wanted = token_hash(token)
        record = self.store.get_by_unique("sessions", wanted, private=True)
        if record is None or not hmac.compare_digest(
                str(record.body.get("token_hash", "")), wanted):
            raise Unauthenticated(_GENERIC)
        body = record.body
        now = self.store.now()
        user = self.store.find("users", body.get("user_id"))
        if user is None or user.body.get("active") is False:
            self._end(record.id, "user is disabled or deleted")
            raise Unauthenticated(_GENERIC)
        if user.body.get("type") == "service":
            self._end(record.id, "a service account cannot have a session")
            raise Unauthenticated(_GENERIC)
        # A restore ends every session of the backup, and no held account starts one.
        # A session of a held account is here only when nothing says where the backup
        # ends (`restorehold`): it waits with the account, and is not ended.
        held = restorehold.refusal(self.store, "users", user.id, "account")
        if held is not None:
            raise held
        why = sessionstate.problem(self.store, body, self._settings(), now)
        if why is not None:
            self._end(record.id, why)
            raise Unauthenticated(_NEEDS_MFA if why == sessionstate.MFA_REQUIRED
                                  else _GENERIC)
        last_seen = float(body.get("last_seen_at") or body.get("started_at") or 0)
        if now - last_seen >= TOUCH_INTERVAL:
            # Not worth a wait: a session that cannot be marked as seen is still valid.
            self.store.touch("sessions", record.id, {"last_seen_at": now}, wait=False)
        return Principal(USER, user_id=user.id, username=user.body.get("username"),
                         session_id=record.id, via=body.get("via"), ip=ip,
                         display_name=user.body.get("display_name"))

    def _end(self, session_id: str, reason: str, actor: Any = None) -> bool:
        try:
            self.store.delete("sessions", session_id, actor=actor, detail={"reason": reason})
            return True
        except NotFoundError:  # already gone: another request ended it first
            return False

    def revoke(self, session_id: str, actor: Any = None, reason: str = "revoked") -> bool:
        """End one session by its id. Returns False when it was already gone."""
        return self._end(session_id, reason, actor)

    def revoke_token(self, token: Any, actor: Any = None, reason: str = "signed out") -> bool:
        """End the session a token belongs to (sign-out)."""
        if not isinstance(token, str) or not _TOKEN.match(token):
            return False
        record = self.store.get_by_unique("sessions", token_hash(token))
        return record is not None and self._end(record.id, reason, actor)

    def revoke_all(self, user_id: str, actor: Any = None, reason: str = "revoked",
                   keep: Optional[str] = None) -> int:
        """End every session of a user, except the one whose id is `keep`."""
        ended = 0
        with self.store.transaction():
            for record in self.store.list_all("sessions", {"user_id": user_id}):
                if record.id != keep and self._end(record.id, reason, actor):
                    ended += 1
        return ended

    def revoke_others(self, user_id: str, keep: Optional[str], actor: Any = None,
                      reason: str = "signed out everywhere else") -> int:
        """End every session of a user but the one whose id is `keep`."""
        return self.revoke_all(user_id, actor, reason, keep=keep)

    def list_for(self, user_id: str) -> List[Any]:
        """A user's sessions that are still good, newest first."""
        settings = self._settings()
        now = self.store.now()
        found = [record for record in self.store.list_all("sessions", {"user_id": user_id})
                 if sessionstate.problem(self.store, record.body, settings, now) is None]
        found.reverse()
        return found

    def passed_mfa(self, session_id: Any) -> bool:
        """True when the session passed two-step sign-in or came from single sign-on."""
        record = self.store.find("sessions", session_id) if isinstance(session_id, str) \
            else None
        return record is not None and sessionstate.passed_mfa(record.body)

    def mark_mfa_passed(self, session_id: str, actor: Any = None) -> None:
        """Record that the user of this session has just proved the second step (they
        set it up from this session)."""
        self.store.mutate("sessions", session_id,
                          lambda body: body.update({"mfa": sessionstate.PASSED}),
                          actor=actor, internal=True,
                          detail={"reason": "two-step sign-in was set up in this session"})

    def purge(self) -> int:
        """Delete sessions past their lifetime or idle limit. Run it now and then."""
        now = self.store.now()
        settings = self._settings()
        ended = 0
        for record in self.store.list_all("sessions"):
            body = record.body
            if sessionstate.expires_at(body, settings) <= now:
                ended += self._end(record.id, "expired")
            elif now > sessionstate.idle_at(body, settings):
                ended += self._end(record.id, "idle")
        return ended
