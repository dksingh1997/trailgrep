"""`Auth`: the entry point the API server uses.

    auth = Auth(store)
    auth.bootstrap()                                   # TRAILGREP_ADMIN_API_KEY, first run
    token, principal = auth.login("alice", password, ip="198.51.100.7")
    principal = auth.authenticate(authorization="Bearer tgk_...", cookie=None)
    auth.access.authorize(principal, "rules:write")

It ties together passwords, lockout, two-step sign-in, sessions, API keys and access
control. There is no HTTP here: every method takes plain values and returns plain values.

Signing in with a password has one step or two. `login` returns a session when the
password is all that is needed. When the account has an authenticator, or the workspace
setting `require_mfa` is on, it raises `MfaRequired` instead; the error carries a
half-session token, and `complete_login` (a code) or `begin_enrollment_login` and
`complete_enrollment_login` (setting the authenticator up) turn it into a session.

Checking a password takes time, and the account can change while it is checked: a new
password, a lockout that began, an account that was disabled. So nothing here acts on
what it read before the check. The act that follows (a session, a half-session, a new
password, a rewritten hash) is one store transaction that reads the account again and
goes on only if it still is the account the password was checked against and is not
locked (`_unchanged`). The store lets one writer work at a time, in this process and in
every other on the same data directory, so the look and the act cannot be separated.
When the account did change, the password is checked once more against what is there
now, which gives the answer the request would have got had it arrived a moment later.
"""

import os
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.store import DuplicateError, ValidationError
from trailgrep.store.records import timestamp

from . import config
from . import restorehold
from . import sessionstate
from .apikeys import ApiKeys, is_key_shaped
from .errors import (AccountLocked, AuthError, Forbidden, MfaRequired,
                     ServiceAccountSignIn, Unauthenticated, WeakPassword)
from .firstrun import FirstRun
from .grants import GrantCeiling
from .lockout import LOCKED_MESSAGE, Lockout
from .mfa import ENROLL, VERIFY, Mfa
from .passwords import (MAX_PASSWORD_CHARS, burn, check_password, hash_password,
                        needs_rehash, verify_password)
from .rbac import USER, AccessControl, Principal, account_scope, is_service
from .sessions import TOKEN_PREFIX, Sessions

_BAD_LOGIN = "invalid user name or password"
_BAD_CHALLENGE = "this sign-in has expired or is not valid; start again with your password"
_NEED_CODE = "enter the 6-digit code from your authenticator app to finish signing in"
_NEED_SETUP = ("this workspace requires two-step sign-in; set it up with an authenticator "
               "app to finish signing in")
_CHANGED = ("this account was changed while its password was being checked; sign in "
            "again and retry")
ANONYMOUS = {"id": "anonymous", "type": "anonymous"}


class _Changed(Exception):
    """The account is no longer what a password was checked against: it has another
    password, or was disabled or deleted, while the check ran. Never leaves this
    module."""


class Auth:
    """Authentication and user lifecycle on top of a `Store`.

    overrides: values that replace the stored `auth` setting. Tests use it to lower the
    password hashing rounds; production code passes nothing.
    """

    def __init__(self, store: Any, overrides: Optional[Mapping[str, Any]] = None):
        self.store = store
        self._overrides = dict(overrides or {})
        self.access = AccessControl(store)
        self.ceiling = GrantCeiling(self.access)
        self.lockout = Lockout(store, self.settings)
        self.mfa = Mfa(store, self.settings, self.lockout)
        self.sessions = Sessions(store, self.settings)
        self.keys = ApiKeys(store, self.access, self.settings, self.ceiling)
        self.firstrun = FirstRun(self)
        # The key of the environment is never held after a restore; which key that is
        # is read where first-run setup reads it.
        self.keys.exempt = self.firstrun.admin_key_hash
        from .serviceaccounts import ServiceAccounts
        self.service_accounts = ServiceAccounts(self)

    def setup_required(self) -> bool:
        """True while no person can sign in: no active human account with a password and
        no single sign-on connection that could admit someone. Accounts without a
        password do not count. Service accounts do not count either, with one exception
        when `TRAILGREP_ADMIN_API_KEY` is not configured: an administrator service
        account with a key that works keeps setup closed. See `trailgrep.auth.firstrun`."""
        return self.firstrun.required()

    def settings(self) -> Dict[str, Any]:
        return config.load(self.store, self._overrides)

    # --- users -----------------------------------------------------------------------

    def _check_roles(self, roles: Sequence[str], field: str = "roles") -> List[str]:
        names = list(dict.fromkeys(roles or []))
        for name in names:
            if self.access.role(name) is None:
                raise ValidationError("role %r does not exist" % (name,), field=field)
        return names

    def password_hash(self, password: Any) -> Optional[str]:
        """The stored form of a new password, made ahead of the change that stores it.

        Hashing is slow on purpose. Whoever calls `create_user` or `set_password` with
        the store's write lock held (inside a transaction of its own) makes the hash
        with this first and passes it as `hashed`: a hash made under the lock would
        make every sign-in and every change wait for it. Nothing is checked here; the
        call that stores the hash still checks the password, and refuses it, as it
        does without one. None for what cannot be hashed, which that call then names."""
        if not isinstance(password, str) or not 0 < len(password) <= MAX_PASSWORD_CHARS:
            return None
        return hash_password(password, self.settings()["password_iterations"])

    def create_user(self, username: str, password: Optional[str] = None,
                    roles: Sequence[str] = (), actor: Any = None,
                    hashed: Optional[str] = None, **fields: Any) -> Any:
        """Create a user. Without a password the user can only sign in through single
        sign-on or act through API keys. Extra fields: email, display_name, type
        (`human` or `service`), source, external_id, active.

        A service account never has a password. When a person or a key creates the
        user, the roles must be ones the creator could hold themselves (see
        `trailgrep.auth.grants`).

        hashed: `password_hash(password)`, from a caller that holds the write lock."""
        settings = self.settings()
        body = {"username": username, "roles": self._check_roles(roles), "active": True,
                "type": "human", "source": "local"}  # type: Dict[str, Any]
        body.update({key: value for key, value in fields.items() if value is not None})
        if is_service(body) and password is not None:
            raise ValidationError("a service account has no password; it acts through "
                                  "API keys", field="password")
        self.ceiling.check_role_names(
            actor, body["roles"], "give a new account the roles %s"
            % ", ".join(body["roles"]), account_scope(body))
        if password is not None:
            problem = check_password(password, username, settings)
            if problem:
                raise WeakPassword(problem)
            body["password_hash"] = hashed if hashed is not None \
                else hash_password(password, settings["password_iterations"])
        with self.store.transaction():
            # The roles were looked up before the password was hashed, which takes a
            # while. A role that was deleted since is refused here, in the transaction
            # of the write: the deletion of a role counts its holders in a transaction
            # of its own, so a new account never keeps the name of a role that is gone.
            self._check_roles(body["roles"])
            return self.store.create("users", body, actor=actor, internal=True)

    def _unchanged(self, checked: Any) -> Any:
        """The account as it is now, for the act that follows a password check.

        `checked` is the user record the password was checked against. Call this inside
        the store transaction that acts on the result: what is found here then still
        holds when the act is written. Raises `_Changed` when the account is gone,
        disabled or has another password by now, and AccountLocked when a lockout began
        meanwhile; the caller's transaction has written nothing at that point."""
        user = self.store.find("users", checked.id, private=True)
        if user is None or user.body.get("active") is False or is_service(user.body) \
                or user.body.get("password_hash") != checked.body.get("password_hash"):
            raise _Changed()
        self.lockout.check(user)
        return user

    @staticmethod
    def _once_more(attempt: Callable[[], Any]) -> Any:
        """Run a password check with what follows it. When the account changed under
        the check, run it once more against the account as it is now. A second change
        in a row is the caller's to answer (`_Changed`)."""
        try:
            return attempt()
        except _Changed:
            return attempt()

    def set_password(self, user_id: str, password: str, actor: Any = None,
                     keep_session: Optional[str] = None, field: str = "password",
                     checked: Any = None, hashed: Optional[str] = None) -> int:
        """Set a new password and end the user's other sessions (all of them, unless
        `keep_session` names the one the change was made from). Half-finished sign-ins
        that were started with the old password end too. `field` is the name of the
        request field the password came in, for the refusal of a weak one. Returns how
        many sessions ended.

        checked: the record the current password was checked against, when the change
        depends on one (`change_password`). The new password is then written only if
        the account still is that record and is not locked (see `_unchanged`).

        hashed: `password_hash(password)`, from a caller that holds the write lock."""
        settings = self.settings()
        user = self.store.get("users", user_id)
        if is_service(user.body):
            raise ServiceAccountSignIn("a service account has no password; it acts "
                                       "through API keys", reason="service account")
        self.ceiling.check_account(actor, user, "set the password of %s, who holds "
                                   "rights you do not" % user.body.get("username"))
        problem = check_password(password, user.body.get("username"), settings)
        if problem:
            raise WeakPassword(problem, field)
        encoded = hashed if hashed is not None \
            else hash_password(password, settings["password_iterations"])
        with self.store.transaction():
            if checked is not None:
                self._unchanged(checked)
            self.store.mutate("users", user_id,
                              lambda body: body.update({"password_hash": encoded}),
                              actor=actor, internal=True)
            self.store.touch("users", user_id, {"auth_state": None})
            ended = self.sessions.revoke_all(user_id, actor, "password changed",
                                             keep=keep_session)
            self.mfa.end_challenges(user_id)
        return ended

    def _own_password(self, user_id: str, password: Any, actor: Any, what: str) -> Any:
        """Check that the caller knows the account's password before a change that would
        let someone who borrowed a session keep the account. A wrong one counts towards
        the lockout. Returns the user record the password was checked against; whoever
        acts on the answer passes it to `_unchanged` inside the transaction of the
        act."""
        user = self.store.find("users", user_id, private=True)
        encoded = user.body.get("password_hash") if user is not None else None
        if user is None or not encoded:
            raise AuthError("this account has no password here; it signs in through "
                            "single sign-on")
        self.lockout.check(user)
        if not verify_password(password, encoded):
            target = {"kind": "users", "id": user_id}
            try:
                locked = self.lockout.failure(user_id)
            except AccountLocked:           # it locked while this password was checked
                self.store.record_audit(actor, what, target, "failure",
                                        {"reason": "locked"})
                raise
            self.store.record_audit(actor, what, target, "failure",
                                    {"reason": "wrong current password"})
            if locked:
                self.store.record_audit(actor, "auth.lockout", target, "failure",
                                        {"seconds": self.settings()["lockout_seconds"]})
            raise Unauthenticated("the current password is not right")
        return user

    def change_password(self, principal: Principal, current: Any, new: Any) -> int:
        """A signed-in user changes their own password. The current password is asked
        for again, and every other session of the user ends. Returns how many ended."""
        if not isinstance(principal, Principal) or principal.kind != USER \
                or not principal.session_id:
            raise Forbidden("sign in with your password to change it; an API key cannot",
                            reason="password change needs a session")

        def attempt() -> int:
            checked = self._own_password(principal.user_id, current, principal,
                                         "auth.password_change")
            return self.set_password(principal.user_id, new, principal,
                                     keep_session=principal.session_id,
                                     field="new_password", checked=checked)

        try:
            ended = self._once_more(attempt)
        except _Changed:
            raise Unauthenticated(_CHANGED)
        self.store.record_audit(principal, "auth.password_change",
                                {"kind": "users", "id": principal.user_id}, "success",
                                {"sessions_ended": ended})
        return ended

    def set_roles(self, user_id: str, roles: Sequence[str], actor: Any = None) -> Any:
        """Replace the roles assigned to a user directly. Takes effect at once. A role
        that is being added must be one the caller could hold themselves; roles that
        are kept or taken away are not checked."""
        names = self._check_roles(roles)
        user = self.store.get("users", user_id)
        added = [name for name in names if name not in (user.body.get("roles") or [])]
        self.ceiling.check_role_names(
            actor, added, "give %s the roles %s" % (user.body.get("username"),
                                                    ", ".join(added)),
            account_scope(user.body), {"kind": "users", "id": user_id})
        return self.store.mutate("users", user_id,
                                 lambda body: body.update({"roles": names}), actor=actor)

    def disable_user(self, user_id: str, actor: Any = None,
                     reason: str = "user disabled") -> Any:
        """Deactivate a user and revoke every session and API key they have."""
        with self.store.transaction():
            record = self.store.mutate("users", user_id,
                                       lambda body: body.update({"active": False}),
                                       actor=actor, detail={"reason": reason})
            self.sessions.revoke_all(user_id, actor, reason)
            self.keys.revoke_all(user_id, actor, reason)
            self.mfa.end_challenges(user_id)
        return record

    def enable_user(self, user_id: str, actor: Any = None) -> Any:
        """Reactivate a user. Revoked sessions and keys do not come back."""
        with self.store.transaction():
            record = self.store.mutate("users", user_id,
                                       lambda body: body.update({"active": True}), actor=actor)
            self.store.touch("users", user_id, {"auth_state": None})
        return record

    def unlock_user(self, user_id: str, actor: Any = None) -> None:
        """Clear a lockout before it runs out."""
        self.store.get("users", user_id)
        self.store.touch("users", user_id, {"auth_state": None})
        self.store.record_audit(actor, "auth.unlock", {"kind": "users", "id": user_id})

    def delete_user(self, user_id: str, actor: Any = None) -> None:
        """Delete a user with their sessions, API keys and group memberships."""
        with self.store.transaction():
            self.store.get("users", user_id)
            self.sessions.revoke_all(user_id, actor, "user deleted")
            self.keys.revoke_all(user_id, actor, "user deleted")
            self.mfa.forget(user_id)
            for group in self.store.list_all("groups"):
                if user_id in (group.body.get("members") or []):
                    self.store.mutate(
                        "groups", group.id,
                        lambda body: body.update({"members": [
                            member for member in body.get("members") or []
                            if member != user_id]}), actor=actor)
            self.store.delete("users", user_id, actor=actor)

    # --- password sign-in ----------------------------------------------------------

    def login(self, username: Any, password: Any, ip: Optional[str] = None,
              user_agent: Optional[str] = None) -> Tuple[str, Principal]:
        """Check a password and start a session. Returns (session token, principal).

        Raises Unauthenticated with the same message for an unknown user, a wrong
        password, a disabled user and a user without a password. Raises AccountLocked
        while a lockout lasts, even for the right password; a name that belongs to no
        account locks the same way, so the answer does not say which names exist.
        Raises MfaRequired when the password was right and a second step must follow.
        Raises CredentialsHeld when the password was right and the account is held
        since a restore (`trailgrep.auth.restorehold`).

        The answer is the one the account calls for at the moment the sign-in is acted
        on, not when it was read: a password that was replaced while it was checked is
        a wrong password, and a lockout that began meanwhile refuses a right one.
        """
        settings = self.settings()
        shown = str(username)[:100] if isinstance(username, str) else ""
        who = dict(ANONYMOUS, ip=ip)

        def refuse(reason: str, user_id: Optional[str] = None) -> Unauthenticated:
            self.store.record_audit(who, "auth.login", {"kind": "users", "id": user_id}
                                    if user_id else None, "failure",
                                    {"username": shown, "reason": reason})
            return Unauthenticated(_BAD_LOGIN)

        def locked_out(seconds: int, user_id: Optional[str] = None) -> AccountLocked:
            self.store.record_audit(who, "auth.login", {"kind": "users", "id": user_id}
                                    if user_id else None, "failure",
                                    {"username": shown, "reason": "locked"})
            return AccountLocked(LOCKED_MESSAGE, retry_after=seconds)

        if not settings["password_login"]:
            raise refuse("password sign-in is turned off")
        looked = {}  # type: Dict[str, Any]

        def attempt() -> Any:
            user = self.store.get_by_unique("users", username, private=True) \
                if isinstance(username, str) else None
            looked["id"] = user.id if user is not None else None
            encoded = user.body.get("password_hash") if user is not None else None
            if user is not None and is_service(user.body):
                encoded = None  # a service account never signs in, whatever was stored
            if user is None or not encoded or user.body.get("active") is False:
                left = self.lockout.phantom_seconds_left(username)
                if left:
                    raise locked_out(left, looked["id"])
                burn(password, settings["password_iterations"])
                try:
                    self.lockout.phantom_failure(username)
                except AccountLocked as err:    # it "locked" while this one was checked
                    raise locked_out(err.retry_after or 1, looked["id"])
                raise refuse("unknown user" if user is None else
                             "service account" if is_service(user.body) else
                             "user is disabled" if encoded else "user has no password",
                             looked["id"])
            left = self.lockout.seconds_left(user)
            if left:
                raise locked_out(left, user.id)
            if not verify_password(password, encoded):
                try:
                    locked = self.lockout.failure(user.id)
                except AccountLocked as err:    # it locked while this one was checked
                    raise locked_out(err.retry_after or 1, user.id)
                if locked:
                    self.store.record_audit(
                        who, "auth.lockout", {"kind": "users", "id": user.id}, "failure",
                        {"username": shown, "seconds": settings["lockout_seconds"]})
                raise refuse("wrong password", user.id)
            # The right password of an account that is held since a restore: no session
            # and no second step. Only someone who knows the password is told so.
            held = restorehold.refusal(self.store, "users", user.id, "account")
            if held is not None:
                self.store.record_audit(who, "auth.login", {"kind": "users", "id": user.id},
                                        "failure", {"username": shown,
                                                    "reason": held.reason})
                raise held
            # The slow part of writing the hash again is done before the store is asked
            # for its one writer's turn.
            upgraded = hash_password(password, settings["password_iterations"]) \
                if needs_rehash(encoded, settings["password_iterations"]) else None
            try:
                return self._password_accepted(user, upgraded, ip, user_agent)
            except AccountLocked as err:        # it locked while this one was checked
                raise locked_out(err.retry_after or 1, user.id)

        try:
            answer = self._once_more(attempt)
        except _Changed:
            raise refuse("the account changed while the password was checked",
                         looked.get("id"))
        if isinstance(answer, MfaRequired):
            raise answer
        return answer

    def _password_accepted(self, checked: Any, upgraded: Optional[str], ip: Optional[str],
                           user_agent: Optional[str]) -> Any:
        """What follows a right password, as one change of the store. The account is
        read again; if it still is what the password was checked against and is not
        locked (`_unchanged`), the session starts, or the wait for the second step.
        `upgraded` is the same password hashed with the rounds wanted now, or None.

        Returns (session token, principal), or the MfaRequired the caller raises now
        that the half-session is written."""
        with self.store.transaction():
            user = self._unchanged(checked)
            if upgraded is not None:
                self.store.mutate("users", user.id,
                                  lambda body: body.update({"password_hash": upgraded}),
                                  internal=True, detail={"reason": "password hash upgraded"})
            need = self.mfa.requirement(user)
            if need is None:
                return self._signed_in(user, "password", ip, user_agent,
                                       sessionstate.NONE, {})
            # The failure count is not cleared here: the sign-in is only half done, and
            # clearing it would hand out a fresh set of guesses at the code every time.
            token, seconds = self.mfa.start_challenge(user.id, need, ip, user_agent)
            self.store.record_audit(self._actor(user, ip), "auth.mfa_challenge",
                                    {"kind": "users", "id": user.id}, "success",
                                    {"purpose": need, "seconds": seconds})
        return MfaRequired(_NEED_CODE if need == VERIFY else _NEED_SETUP, token, need,
                           seconds)

    @staticmethod
    def _actor(user: Any, ip: Optional[str]) -> Dict[str, Any]:
        return {"id": user.id, "type": "user", "name": user.body.get("username"),
                "user_id": user.id, "ip": ip, "via": "password"}

    def _signed_in(self, user: Any, via: str, ip: Optional[str], user_agent: Optional[str],
                   mfa: str, detail: Dict[str, Any]) -> Tuple[str, Principal]:
        """Finish a sign-in: clear the failure count, start the session, record it. The
        caller read `user` inside the store transaction this runs in, so the count that
        is cleared is the one it looked at."""
        with self.store.transaction():
            self.store.touch("users", user.id,
                             {"auth_state": None,
                              "last_login_at": timestamp(self.store.now())})
            token, session = self.sessions.create(user.id, via, ip, user_agent, mfa)
            principal = Principal("user", user_id=user.id,
                                  username=user.body.get("username"),
                                  session_id=session.id, via=via, ip=ip,
                                  display_name=user.body.get("display_name"))
            self.store.record_audit(principal, "auth.login",
                                    {"kind": "users", "id": user.id}, "success",
                                    dict(detail, via=via))
        return token, principal

    def _second_step_done(self, record: Any, user: Any, ip: Optional[str],
                          user_agent: Optional[str],
                          detail: Dict[str, Any]) -> Tuple[str, Principal]:
        """What follows a right code, as one change of the store. The half-session is
        ended, which one request only can do, and none after a new password, a reset of
        the second step or the end of the account ended it; the account is read again;
        the session starts. A lockout that began meanwhile refuses this sign-in too."""
        left = 0
        with self.store.transaction():
            if self.mfa.end_challenge(record.id):
                now = self.store.find("users", user.id, private=True)
                if now is not None and now.body.get("active") is not False:
                    left = self.lockout.seconds_left(now)
                    if not left:
                        return self._signed_in(now, "password", ip, user_agent,
                                               sessionstate.PASSED, detail)
        if left:
            self.store.record_audit(self._actor(user, ip), "auth.login",
                                    {"kind": "users", "id": user.id}, "failure",
                                    {"reason": "locked"})
            raise AccountLocked(LOCKED_MESSAGE, retry_after=left)
        raise Unauthenticated(_BAD_CHALLENGE)   # another request finished it first

    def _count_failure(self, user_id: str, settings: Optional[Dict[str, Any]] = None) -> bool:
        """Add one failed attempt atomically. True when this one locked the account."""
        return self.lockout.failure(user_id)

    # --- the second step of a password sign-in -------------------------------------------

    def _challenge_user(self, challenge_token: Any, purpose: str) -> Tuple[Any, Any]:
        """(half-session record, its user read with private fields). Raises
        Unauthenticated with one message for every way the half-session can be bad."""
        record = self.mfa.challenge(challenge_token, purpose)
        user = self.store.find("users", record.body.get("user_id"), private=True)
        if user is None or user.body.get("active") is False \
                or self.mfa.enabled(user.id) != (purpose == VERIFY):
            self.mfa.end_challenge(record.id)
            raise Unauthenticated(_BAD_CHALLENGE)
        return record, user

    def _second_step(self, record: Any, user: Any, ip: Optional[str], check: Any) -> Any:
        """Run `check` (which raises on a wrong code) for a half-session and keep count."""
        who = self._actor(user, ip)
        try:
            self.lockout.check(user)
            return check(who)
        except AccountLocked:
            self.mfa.end_challenge(record.id)
            self.store.record_audit(who, "auth.login", {"kind": "users", "id": user.id},
                                    "failure", {"reason": "locked"})
            raise
        except Unauthenticated:
            if self.mfa.challenge_failed(record.id):
                raise Unauthenticated("too many wrong codes; start again with your "
                                      "password")
            raise

    def complete_login(self, challenge_token: Any, code: Any, ip: Optional[str] = None,
                       user_agent: Optional[str] = None) -> Tuple[str, Principal]:
        """The second step: a code from the authenticator app, or a recovery code.
        Returns (session token, principal). The half-session works once."""
        record, user = self._challenge_user(challenge_token, VERIFY)
        method = self._second_step(record, user, ip,
                                   lambda who: self.mfa.verify(user.id, code, who))
        return self._second_step_done(record, user, ip, user_agent, {"mfa": method})

    def begin_enrollment_login(self, challenge_token: Any,
                               ip: Optional[str] = None) -> Dict[str, Any]:
        """Start setting up the authenticator for a user who must do so to sign in.
        Returns the secret and the `otpauth://` URI, once."""
        _, user = self._challenge_user(challenge_token, ENROLL)
        return self.mfa.begin_enrollment(user.id, self._actor(user, ip))

    def complete_enrollment_login(self, challenge_token: Any, code: Any,
                                  ip: Optional[str] = None,
                                  user_agent: Optional[str] = None
                                  ) -> Tuple[str, Principal, List[str]]:
        """Confirm the authenticator with its first code and finish signing in. Returns
        (session token, principal, the ten recovery codes)."""
        record, user = self._challenge_user(challenge_token, ENROLL)
        codes = self._second_step(
            record, user, ip, lambda who: self.mfa.confirm_enrollment(user.id, code, who))
        token, principal = self._second_step_done(record, user, ip, user_agent,
                                                  {"mfa": "totp", "enrolled": True})
        return token, principal, codes

    # --- two-step sign-in from a session -------------------------------------------------

    def _session_user(self, principal: Any, what: str) -> str:
        if not isinstance(principal, Principal) or principal.kind != USER \
                or not principal.session_id or not principal.user_id:
            raise Forbidden("sign in with your password to %s; an API key cannot" % what,
                            reason="needs a session")
        if principal.via == sessionstate.SSO:
            raise AuthError("this account signs in through single sign-on, where your "
                            "identity provider handles two-step sign-in")
        return principal.user_id

    def enroll_begin(self, principal: Principal, password: Any) -> Dict[str, Any]:
        """A signed-in user starts setting up an authenticator. The password is asked for
        again, so that a borrowed session cannot attach someone else's authenticator."""
        user_id = self._session_user(principal, "set up two-step sign-in")

        def attempt() -> Dict[str, Any]:
            checked = self._own_password(user_id, password, principal, "mfa.enroll_start")
            with self.store.transaction():
                self._unchanged(checked)
                return self.mfa.begin_enrollment(user_id, principal)

        try:
            return self._once_more(attempt)
        except _Changed:
            raise Unauthenticated(_CHANGED)

    def enroll_confirm(self, principal: Principal, code: Any) -> List[str]:
        """Turn two-step sign-in on from a session. This session counts as having passed
        it; the user's other sessions end. Returns the recovery codes."""
        user_id = self._session_user(principal, "set up two-step sign-in")
        self.lockout.check(self.store.find("users", user_id, private=True))
        codes = self.mfa.confirm_enrollment(user_id, code, principal)
        with self.store.transaction():
            self.sessions.mark_mfa_passed(principal.session_id, principal)
            self.sessions.revoke_all(user_id, principal, "two-step sign-in was turned on",
                                     keep=principal.session_id)
        return codes

    def mfa_disable(self, principal: Principal, code: Any) -> None:
        """A user turns their own two-step sign-in off, with a valid code. Refused while
        the workspace requires it."""
        user_id = self._session_user(principal, "turn two-step sign-in off")
        if self.settings()["require_mfa"]:
            raise Forbidden("this workspace requires two-step sign-in, so it cannot be "
                            "turned off", reason="require_mfa is on")
        if not self.mfa.enabled(user_id):
            raise AuthError("two-step sign-in is not on for this account")
        self.mfa.verify(user_id, code, principal)
        self.mfa.remove(user_id, principal, "mfa.disable")

    def mfa_recovery_codes(self, principal: Principal, code: Any) -> List[str]:
        """Replace the caller's recovery codes, after a valid code."""
        user_id = self._session_user(principal, "make new recovery codes")
        if not self.mfa.enabled(user_id):
            raise AuthError("two-step sign-in is not on for this account")
        self.mfa.verify(user_id, code, principal)
        return self.mfa.new_recovery_codes(user_id, principal)

    def mfa_reset(self, user_id: str, actor: Any = None,
                  reason: Optional[str] = None) -> bool:
        """An administrator removes a user's authenticator and recovery codes (a lost
        phone). Every session of the user ends; they set two-step sign-in up again at
        their next sign-in if the workspace requires it. False when there was none."""
        user = self.store.get("users", user_id)
        self.ceiling.check_account(actor, user, "remove the second sign-in step of %s, "
                                   "who holds rights you do not" % user.body.get("username"))
        with self.store.transaction():
            removed = self.mfa.remove(user_id, actor, "mfa.reset", reason)
            if removed:
                self.sessions.revoke_all(user_id, actor, "two-step sign-in was reset")
        return removed

    def logout(self, token: Any, actor: Any = None) -> bool:
        """End the session behind a token. Safe to call with any value."""
        return self.sessions.revoke_token(token, actor)

    # --- request authentication ------------------------------------------------------

    def authenticate(self, authorization: Optional[str] = None,
                     session_token: Optional[str] = None,
                     ip: Optional[str] = None) -> Principal:
        """The principal for one request.

        authorization: the `Authorization` header (`Bearer tgk_...` for an API key, or
        `Bearer pls_...` for a session token used outside a browser).
        session_token: the value of the session cookie, when there is no header.
        A header wins over a cookie. Raises Unauthenticated when neither is valid.
        """
        if authorization:
            scheme, _, value = authorization.strip().partition(" ")
            value = value.strip()
            if scheme.lower() != "bearer" or not value:
                raise Unauthenticated("use Authorization: Bearer <api key>")
            if value.startswith(TOKEN_PREFIX):
                return self.sessions.authenticate(value, ip)
            return self.keys.authenticate(value, ip)
        if session_token:
            return self.sessions.authenticate(session_token, ip)
        raise Unauthenticated("no credentials were sent")

    # --- first run ---------------------------------------------------------------------

    def bootstrap(self, env: Optional[Mapping[str, str]] = None,
                  username: str = "admin") -> Optional[Any]:
        """Create the first API key from TRAILGREP_ADMIN_API_KEY.

        Does nothing when the variable is unset or the key already exists. Otherwise it
        makes sure a user named `admin` with the `admin` role exists and gives that
        user this key. Returns the key record when one was created.

        Several processes may start on one empty data directory at the same moment with
        the same variable (a server and a worker, say), and all of them may look before
        any has written. The store keeps a key once and lets one process write at a
        time, so the write decides: one creates the key, and each of the others is
        refused, has changed nothing, and finds the key there.
        """
        env = self.store.env if env is None else env
        self.firstrun.use_env(env)   # setup asks for this key while it is configured
        key = (env.get("TRAILGREP_ADMIN_API_KEY") or "").strip()
        if not key:
            return None
        if not is_key_shaped(key):
            raise AuthError("TRAILGREP_ADMIN_API_KEY must be tgk_ followed by 32 lower-case "
                            "hex characters; make one with: python3 -c \"import secrets; "
                            "print('tgk_' + secrets.token_hex(16))\"")
        from .apikeys import key_hash
        if self.store.get_by_unique("api_keys", key_hash(key)) is not None:
            return None
        try:
            with self.store.transaction():
                user = self.store.get_by_unique("users", username)
                if user is None:
                    user = self.create_user(username, roles=["admin"], type="service",
                                            display_name="Bootstrap administrator")
                elif "admin" not in (user.body.get("roles") or []):
                    raise AuthError("cannot bootstrap: user %r exists without the admin "
                                    "role" % username)
                _, record = self.keys.create(user.id, "bootstrap (TRAILGREP_ADMIN_API_KEY)",
                                             roles=["admin"], key=key)
        except DuplicateError:
            # Another process made the key between the look above and this write. What
            # this one wrote was undone as a whole.
            if self.store.get_by_unique("api_keys", key_hash(key)) is None:
                raise
            return None
        return record


def default_data_dir(env: Optional[Mapping[str, str]] = None) -> str:
    env = os.environ if env is None else env
    return env.get("TRAILGREP_DATA_DIR") or os.path.join(os.getcwd(), "data")


def open_store(env: Optional[Mapping[str, str]] = None) -> Any:
    """Open `<TRAILGREP_DATA_DIR>/trailgrep.db`, the metadata database from the API spec."""
    from trailgrep.store import Store
    return Store(os.path.join(default_data_dir(env), "trailgrep.db"), env=env)


__all__ = ["Auth", "open_store", "default_data_dir"]
