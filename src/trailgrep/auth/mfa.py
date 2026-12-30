"""Two-step sign-in for local accounts: an authenticator app (TOTP) and recovery codes.

    mfa = auth.mfa
    shown = mfa.begin_enrollment(user_id, actor)     # {"secret", "otpauth_uri", ...}: once
    codes = mfa.confirm_enrollment(user_id, "492039", actor)   # ten recovery codes: once
    mfa.verify(user_id, "492039")                    # "totp" or "recovery_code", or raises

What is kept, in the store kind `mfa_factors` (one record per user):

- The shared secret, as a secret field. The store encrypts it with TRAILGREP_SECRET_KEY like
  every other secret, never returns it from a read, and re-encrypts it when the key is
  rotated. It leaves the server once, in the answer of `begin_enrollment`.
- The last time step a code was accepted for. A code for that step or an earlier one is
  refused, so a code works once, also when someone reads it over a shoulder.
- Ten recovery codes as salted SHA-256 hashes (80 random bits each). A code is deleted
  when it is used.

The half-session between the password and the code is a record of the kind
`mfa_challenges`. Its token (`plm_` and 256 random bits, stored as a hash) is not a
session: nothing but the second step accepts it.

Neither kind is audited as a store change, so no field of a factor reaches the audit
log. What happened is recorded by name instead (`mfa.enroll`, `mfa.reset`, `auth.mfa`).
"""

import hashlib
import hmac
import re
import secrets
import threading
import weakref
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from trailgrep.store import NotFoundError, timestamp

from . import totp
from .errors import AuthError, MfaUnavailable, Unauthenticated

FACTORS = "mfa_factors"
CHALLENGES = "mfa_challenges"
TOKEN_PREFIX = "plm_"
_TOKEN = re.compile(r"^plm_[A-Za-z0-9_-]{43}\Z")
RECOVERY_CODES = 10
_RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"   # no i, l, o, 0 or 1
_RECOVERY_CHARS = 16                                     # 31^16: 79 bits
MAX_CHALLENGES_PER_USER = 5
VERIFY, ENROLL = "verify", "enroll"
BAD_CODE = ("that code is not right or was already used; wait for the next code in your "
            "authenticator app, or use a recovery code")
_GENERIC = "this sign-in has expired or is not valid; start again with your password"

_ready_lock = threading.Lock()
_ready = weakref.WeakSet()  # type: Any


def _register() -> None:
    from trailgrep.store import KINDS, KindSpec, register
    if FACTORS not in KINDS:
        register(KindSpec(FACTORS, "mfa", "mfa_factor", unique="user_id",
                          secrets=("secret",),
                          private=("recovery", "recovery_salt", "last_step"),
                          audit=False, label="user_id"))
    if CHALLENGES not in KINDS:
        register(KindSpec(CHALLENGES, "mfc", "mfa_challenge", unique="token_hash",
                          private=("token_hash",), indexed=("user_id",), audit=False,
                          label="user_id"))


def _settings_hook(body: Dict[str, Any], ctx: Any) -> None:
    """Refuse to require two-step sign-in on a server that cannot store its secrets:
    nobody could set it up, so nobody could sign in with a password again."""
    from trailgrep.store import ValidationError
    value = body.get("value") if body.get("name") == "auth" else None
    if isinstance(value, dict) and value.get("require_mfa") is True \
            and not ctx.store.box.configured:
        raise ValidationError(
            "require_mfa cannot be turned on: this server has no secret key "
            "(TRAILGREP_SECRET_KEY), so it cannot keep authenticator secrets and nobody "
            "could sign in. Set the key, restart the server, then turn this on.",
            field="value.require_mfa")


def _register_hooks() -> None:
    from trailgrep.store import KINDS, add_validator
    hooks = KINDS["settings"].validators if "settings" in KINDS else None
    if hooks is not None and _settings_hook not in hooks:
        add_validator("settings", _settings_hook)


_register()
_register_hooks()


def ensure(store: Any) -> None:
    """Give a store the two tables. A store opened before this module was imported does
    not have them yet."""
    if store in _ready:
        return
    with _ready_lock:
        if store in _ready:
            return
        _register()
        from trailgrep.store.schema import create_kind_table
        with store.transaction() as conn:
            create_kind_table(conn, FACTORS, ())
            create_kind_table(conn, CHALLENGES, ("user_id",))
        _ready.add(store)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_recovery_code() -> str:
    raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(_RECOVERY_CHARS))
    return "-".join(raw[start:start + 4] for start in range(0, _RECOVERY_CHARS, 4))


def clean_recovery_code(code: Any) -> Optional[str]:
    """A typed recovery code without spaces, dashes and capitals, or None."""
    if not isinstance(code, str):
        return None
    text = "".join(code.split()).replace("-", "").lower()
    if len(text) != _RECOVERY_CHARS or any(char not in _RECOVERY_ALPHABET for char in text):
        return None
    return text


def recovery_hash(salt: str, code: str) -> str:
    return hmac.new(bytes.fromhex(salt), code.encode("ascii"), hashlib.sha256).hexdigest()


class Mfa:
    def __init__(self, store: Any, settings: Callable[[], Dict[str, Any]], lockout: Any):
        self.store = store
        self._settings = settings
        self.lockout = lockout

    # --- reading -----------------------------------------------------------------------

    def _factor(self, user_id: Any) -> Any:
        ensure(self.store)
        if not isinstance(user_id, str) or not user_id:
            return None
        return self.store.get_by_unique(FACTORS, user_id, private=True)

    def enabled(self, user_id: Any) -> bool:
        """True when the user has a confirmed authenticator."""
        record = self._factor(user_id)
        return record is not None and record.body.get("confirmed") is True

    def requirement(self, user: Any) -> Optional[str]:
        """What a password sign-in of this user still needs: `verify` (a code),
        `enroll` (the workspace requires two-step sign-in and the user has not set it
        up), or None."""
        if self.enabled(user.id):
            return VERIFY
        if self._settings()["require_mfa"]:
            return ENROLL
        return None

    def status(self, user_id: str) -> Dict[str, Any]:
        """What a user may know about their own second step. No secret, no hash."""
        record = self._factor(user_id)
        body = record.body if record is not None else {}
        on = body.get("confirmed") is True
        return {
            "enabled": on,
            "pending": record is not None and not on,
            "required": bool(self._settings()["require_mfa"]),
            "method": "totp" if on else None,
            "confirmed_at": body.get("confirmed_at") if on else None,
            "last_used_at": body.get("last_used_at") if on else None,
            "recovery_codes_left": len(body.get("recovery") or []) if on else 0,
        }

    def states(self, user_ids: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        """What an administrator may see of other people's second step, for a list of
        users: `{user_id: {"enabled", "methods", "enrolled_at"}}`, with an entry for
        every id asked for. A set-up that was started and never confirmed counts as
        off. Reads the public part of the factors only: no secret, no recovery code."""
        ensure(self.store)
        wanted = [ident for ident in user_ids if isinstance(ident, str) and ident]
        found = {ident: {"enabled": False, "methods": [], "enrolled_at": None}
                 for ident in wanted}  # type: Dict[str, Dict[str, Any]]
        for start in range(0, len(wanted), 400):
            for record in self.store.list_all(FACTORS,
                                              {"user_id": wanted[start:start + 400]}):
                if record.body.get("confirmed") is True:
                    found[record.body["user_id"]] = {
                        "enabled": True, "methods": ["totp"],
                        "enrolled_at": record.body.get("confirmed_at")}
        return found

    # --- enrolment ---------------------------------------------------------------------

    def begin_enrollment(self, user_id: str, actor: Any = None) -> Dict[str, Any]:
        """Make a new secret for the user and return it with the URI an authenticator app
        scans. This is the only time the secret leaves the server. Calling it again
        before confirming makes another secret; the earlier one stops working."""
        ensure(self.store)
        user = self.store.get("users", user_id)
        if not self.store.box.configured:
            raise MfaUnavailable(
                "two-step sign-in is not available: the server has no TRAILGREP_SECRET_KEY, "
                "which it needs to keep authenticator secrets encrypted. Ask an "
                "administrator to set it")
        with self.store.transaction():
            existing = self._factor(user_id)
            if existing is not None and existing.body.get("confirmed") is True:
                raise AuthError("two-step sign-in is already on for this account; turn it "
                                "off first, or ask an administrator to reset it")
            if existing is not None:
                self.store.delete(FACTORS, existing.id)
            secret = totp.new_secret()
            self.store.create(FACTORS, {"user_id": user_id, "secret": secret,
                                        "confirmed": False,
                                        "created_at": timestamp(self.store.now())},
                              internal=True)
        self.store.record_audit(actor, "mfa.enroll_start", {"kind": "users", "id": user_id})
        account = user.body.get("username") or user_id
        return {"secret": secret, "otpauth_uri": totp.otpauth_uri(secret, account),
                "issuer": totp.ISSUER, "account": account, "algorithm": totp.ALGORITHM,
                "digits": totp.DIGITS, "period": totp.PERIOD}

    def confirm_enrollment(self, user_id: str, code: Any, actor: Any = None) -> List[str]:
        """Turn two-step sign-in on once the user proves the app works. Returns the ten
        recovery codes; they are shown this once and stored only as hashes. A wrong code
        counts as a failed sign-in."""
        who = actor if actor is not None else {"id": user_id, "type": "user"}
        with self.store.transaction():
            record = self._factor(user_id)
            if record is None or record.body.get("confirmed") is True:
                raise AuthError("there is no two-step set-up waiting for a code; start "
                                "the set-up again")
            secret = self.store.reveal(FACTORS, record.id).body["secret"]
            step = totp.matching_step(secret, code, self.store.now())
            if step is not None:
                codes, salt = self._fresh_codes()
                moment = timestamp(self.store.now())

                def confirm(body: Dict[str, Any]) -> None:
                    body.update({"confirmed": True, "confirmed_at": moment,
                                 "last_step": step, "last_used_at": moment,
                                 "recovery_salt": salt,
                                 "recovery": [recovery_hash(salt, clean_recovery_code(item))
                                              for item in codes]})

                self.store.mutate(FACTORS, record.id, confirm, internal=True)
        if step is None:
            self._failed(user_id, who, "wrong code while setting up two-step sign-in")
        self.store.record_audit(who, "mfa.enroll", {"kind": "users", "id": user_id},
                                "success", {"method": "totp",
                                            "recovery_codes": RECOVERY_CODES})
        return codes

    @staticmethod
    def _fresh_codes() -> Tuple[List[str], str]:
        return [new_recovery_code() for _ in range(RECOVERY_CODES)], secrets.token_hex(16)

    # --- the second step -----------------------------------------------------------------

    def _match(self, user_id: str, code: Any) -> Tuple[Optional[str], int]:
        """(`totp`, `recovery_code` or None; recovery codes left). Looking at the
        lockout, accepting a code and remembering that it was used are one transaction:
        a code is not accepted for an account that locked a moment before."""
        with self.store.transaction():
            self.lockout.check(self.store.find("users", user_id, private=True))
            record = self._factor(user_id)
            if record is None or record.body.get("confirmed") is not True:
                return None, 0
            body = record.body
            left = len(body.get("recovery") or [])
            now = self.store.now()
            moment = timestamp(now)
            if totp.clean_code(code) is not None:
                secret = self.store.reveal(FACTORS, record.id).body["secret"]
                step = totp.matching_step(secret, code, now)
                last = body.get("last_step")
                if step is None or (isinstance(last, int) and step <= last):
                    return None, left
                self.store.mutate(FACTORS, record.id, lambda stored: stored.update(
                    {"last_step": step, "last_used_at": moment}), internal=True)
                return "totp", left
            typed = clean_recovery_code(code)
            salt = body.get("recovery_salt")
            if typed is None or not isinstance(salt, str):
                return None, left
            wanted = recovery_hash(salt, typed)
            found = None
            for stored_hash in body.get("recovery") or []:
                if hmac.compare_digest(str(stored_hash), wanted):
                    found = stored_hash
            if found is None:
                return None, left

            def spend(stored: Dict[str, Any]) -> None:
                stored["recovery"] = [item for item in stored.get("recovery") or []
                                      if item != found]
                stored["last_used_at"] = moment

            self.store.mutate(FACTORS, record.id, spend, internal=True)
            return "recovery_code", left - 1

    def _failed(self, user_id: str, who: Any, reason: str) -> None:
        """Record a wrong code, feed the lockout and raise."""
        locked = self.lockout.failure(user_id)
        target = {"kind": "users", "id": user_id}
        self.store.record_audit(who, "auth.mfa", target, "failure", {"reason": reason})
        if locked:
            self.store.record_audit(who, "auth.lockout", target, "failure",
                                    {"seconds": self._settings()["lockout_seconds"],
                                     "reason": reason})
        raise Unauthenticated(BAD_CODE)

    def verify(self, user_id: str, code: Any, actor: Any = None) -> str:
        """Check a code from the authenticator app or a recovery code. Returns which it
        was (`totp` or `recovery_code`). Raises AccountLocked while the account is
        locked, even for the right code, and Unauthenticated for a wrong or used one;
        a wrong code counts towards the lockout."""
        who = actor if actor is not None else {"id": user_id, "type": "user"}
        self.lockout.check(self.store.find("users", user_id, private=True))
        method, left = self._match(user_id, code)
        if method is None:
            self._failed(user_id, who, "wrong or reused code")
        if method == "recovery_code":
            self.store.record_audit(who, "mfa.recovery_code_used",
                                    {"kind": "users", "id": user_id}, "success",
                                    {"left": left})
        return str(method)

    def new_recovery_codes(self, user_id: str, actor: Any = None) -> List[str]:
        """Replace the recovery codes. The old ones stop working. Returns the new ten."""
        record = self._factor(user_id)
        if record is None or record.body.get("confirmed") is not True:
            raise AuthError("two-step sign-in is not on for this account")
        codes, salt = self._fresh_codes()
        self.store.mutate(FACTORS, record.id, lambda body: body.update(
            {"recovery_salt": salt, "recovery": [recovery_hash(salt, clean_recovery_code(item))
                                                 for item in codes]}), internal=True)
        self.store.record_audit(actor, "mfa.recovery_codes", {"kind": "users", "id": user_id},
                                "success", {"count": RECOVERY_CODES})
        return codes

    def remove(self, user_id: str, actor: Any = None, action: str = "mfa.disable",
               reason: Optional[str] = None) -> bool:
        """Delete the user's authenticator, recovery codes and half-sessions. False when
        there was nothing to delete. `action` names the audit event."""
        record = self._factor(user_id)
        self.end_challenges(user_id)
        if record is None:
            return False
        try:
            self.store.delete(FACTORS, record.id)
        except NotFoundError:
            return False
        detail = {"was_confirmed": record.body.get("confirmed") is True}
        if reason:
            detail["reason"] = reason
        self.store.record_audit(actor, action, {"kind": "users", "id": user_id}, "success",
                                detail)
        return True

    def forget(self, user_id: str) -> None:
        """Drop everything kept for a user that is being deleted. Not audited by itself:
        the deletion of the user is."""
        record = self._factor(user_id)
        self.end_challenges(user_id)
        if record is not None:
            try:
                self.store.delete(FACTORS, record.id)
            except NotFoundError:
                pass

    # --- half-sessions -------------------------------------------------------------------

    def start_challenge(self, user_id: str, purpose: str, ip: Optional[str] = None,
                        user_agent: Optional[str] = None) -> Tuple[str, int]:
        """Start the wait for a second step. Returns (token, seconds it lasts)."""
        ensure(self.store)
        settings = self._settings()
        now = self.store.now()
        self.purge(now)
        mine = self.store.list_all(CHALLENGES, {"user_id": user_id})
        for old in mine[:max(0, len(mine) - MAX_CHALLENGES_PER_USER + 1)]:
            self._end(old.id)
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        seconds = int(settings["mfa_challenge_seconds"])
        body = {"user_id": user_id, "token_hash": token_hash(token), "purpose": purpose,
                "started_at": now, "expires_at": now + seconds, "attempts": 0}
        if ip:
            body["ip"] = str(ip)[:64]
        if user_agent:
            body["user_agent"] = str(user_agent)[:300]
        self.store.create(CHALLENGES, body, internal=True)
        return token, seconds

    def challenge(self, token: Any, purpose: Optional[str] = None) -> Any:
        """The half-session behind a token. Raises Unauthenticated with one message when
        the token is malformed, unknown, expired, used up, or for another purpose."""
        ensure(self.store)
        if not isinstance(token, str) or not _TOKEN.match(token):
            raise Unauthenticated(_GENERIC)
        wanted = token_hash(token)
        record = self.store.get_by_unique(CHALLENGES, wanted, private=True)
        if record is None or not hmac.compare_digest(
                str(record.body.get("token_hash", "")), wanted):
            raise Unauthenticated(_GENERIC)
        if float(record.body.get("expires_at") or 0) <= self.store.now():
            self._end(record.id)
            raise Unauthenticated(_GENERIC)
        if purpose is not None and record.body.get("purpose") != purpose:
            raise Unauthenticated(_GENERIC)
        return record

    def challenge_failed(self, challenge_id: str) -> bool:
        """Count a wrong code against a half-session. True when that used it up, and the
        sign-in has to start again with the password."""
        limit = int(self._settings()["mfa_challenge_attempts"])
        with self.store.transaction():
            record = self.store.find(CHALLENGES, challenge_id, private=True)
            if record is None:
                return True
            attempts = int(record.body.get("attempts") or 0) + 1
            if attempts >= limit:
                self._end(challenge_id)
                return True
            self.store.mutate(CHALLENGES, challenge_id,
                              lambda body: body.update({"attempts": attempts}), internal=True)
            return False

    def _end(self, challenge_id: str) -> bool:
        try:
            self.store.delete(CHALLENGES, challenge_id)
            return True
        except NotFoundError:
            return False

    def end_challenge(self, challenge_id: str) -> bool:
        return self._end(challenge_id)

    def end_challenges(self, user_id: str) -> int:
        ensure(self.store)
        return sum(self._end(record.id)
                   for record in self.store.list_all(CHALLENGES, {"user_id": user_id}))

    def purge(self, now: Optional[float] = None) -> int:
        """Delete half-sessions whose time ran out."""
        ensure(self.store)
        moment = self.store.now() if now is None else now
        stale = self.store.list(CHALLENGES, {"expires_at": {"lte": moment}}, limit=200)
        return sum(self._end(record.id) for record in stale.items)


__all__ = ["Mfa", "FACTORS", "CHALLENGES", "TOKEN_PREFIX", "RECOVERY_CODES", "VERIFY",
           "ENROLL", "BAD_CODE", "ensure", "new_recovery_code", "clean_recovery_code",
           "recovery_hash", "token_hash"]
