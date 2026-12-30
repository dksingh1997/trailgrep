"""Failed sign-in counting and account lockout.

One counter per account, kept in the user's private `auth_state`, is fed by every kind
of failed sign-in: a wrong password, a wrong code from the authenticator app, a wrong
recovery code, a wrong current password when changing it. When it reaches
`lockout_threshold` the account locks for `lockout_seconds`. A complete sign-in clears
the counter; a right password that is still waiting for its second step does not, or a
thief who has the password could reset the count before every guess at the code.

The lockout is looked at again at the moment an attempt is acted on, inside the store
transaction that counts it or starts the session. Attempts that were sent together and
all read the account before it locked are therefore answered in turn: once the
threshold is reached, every one that follows gets the answer of a locked account,
right or wrong, so sending many guesses at once gives no more guesses than sending them
one after the other.

Names that do not belong to an account that can sign in are counted too and "lock" the
same way. Without that, five wrong passwords would answer 429 for a real account and 401
for a made-up name, and the difference would tell an attacker which user names exist.

Every counter is in the store, none in the memory of a process: restarting the server
does not hand an attacker a fresh set of guesses, and several server processes on one
data directory count together. Counters for made-up names are records of the kind
`login_attempts`, keyed by a hash of the name. One is deleted when its lock has run out,
and the table is capped at `MAX_PHANTOMS` names, oldest first.
"""

import hashlib
from typing import Any, Callable, Dict, Optional

from trailgrep.store import NotFoundError

from .errors import AccountLocked

LOCKED_MESSAGE = "too many failed sign-ins; try again later"
ATTEMPTS = "login_attempts"
MAX_PHANTOMS = 10000
_PURGE_BATCH = 200


def _register() -> None:
    from trailgrep.store import KINDS, KindSpec, register
    if ATTEMPTS not in KINDS:
        register(KindSpec(ATTEMPTS, "lat", "login_attempt", unique="name_hash",
                          indexed=("locked_until",), audit=False, label="name_hash"))


_register()


def name_hash(name: str) -> str:
    """What a made-up user name is kept as: the list of names people tried is not
    something to leave in the database."""
    return hashlib.sha256(("login-name:" + name).encode("utf-8")).hexdigest()


class Lockout:
    def __init__(self, store: Any, settings: Callable[[], Dict[str, Any]]):
        self.store = store
        self._settings = settings

    # --- real accounts -----------------------------------------------------------------

    def seconds_left(self, user: Any) -> int:
        """Seconds until a locked account opens again; 0 when it is not locked. `user` is
        a user record read with `private=True`."""
        state = (user.body.get("auth_state") or {}) if user is not None else {}
        left = float(state.get("locked_until") or 0) - self.store.now()
        return int(left) + 1 if left > 0 else 0

    def check(self, user: Any) -> None:
        """Raise AccountLocked while the account is locked."""
        left = self.seconds_left(user)
        if left:
            raise AccountLocked(LOCKED_MESSAGE, retry_after=left)

    def failure(self, user_id: str) -> bool:
        """Add one failed attempt atomically. True when this one locked the account.

        Raises AccountLocked when the account is locked by now. An attempt that read
        the account before the lockout began is answered like every attempt made
        during it: it is not counted, and it does not start a new count, which would
        drop the lockout."""
        settings = self._settings()
        with self.store.transaction():
            user = self.store.find("users", user_id, private=True)
            if user is None:
                return False
            self.check(user)
            now = self.store.now()
            state = dict(user.body.get("auth_state") or {})
            attempts = int(state.get("failed_attempts") or 0) + 1
            locked = attempts >= settings["lockout_threshold"]
            state = {"failed_attempts": 0 if locked else attempts, "last_failed_at": now}
            if locked:
                state["locked_until"] = now + settings["lockout_seconds"]
            self.store.touch("users", user_id, {"auth_state": state})
            return locked

    def clear(self, user_id: str) -> None:
        self.store.touch("users", user_id, {"auth_state": None})

    # --- names with no account behind them ---------------------------------------------

    @staticmethod
    def _name(username: Any) -> Optional[str]:
        if not isinstance(username, str) or not username.strip():
            return None
        return username.strip().casefold()[:254]

    def _phantom(self, name: str) -> Any:
        _register()
        return self.store.get_by_unique(ATTEMPTS, name_hash(name))

    def _forget(self, record_id: str) -> None:
        try:
            self.store.delete(ATTEMPTS, record_id)
        except NotFoundError:
            pass                              # another request removed it first

    def phantom_seconds_left(self, username: Any) -> int:
        name = self._name(username)
        if name is None:
            return 0
        record = self._phantom(name)
        if record is None:
            return 0
        until = float(record.body.get("locked_until") or 0)
        left = until - self.store.now()
        if left > 0:
            return int(left) + 1
        if until:
            self._forget(record.id)           # the lock ran out: start counting afresh
        return 0

    def phantom_check(self, username: Any) -> None:
        left = self.phantom_seconds_left(username)
        if left:
            raise AccountLocked(LOCKED_MESSAGE, retry_after=left)

    def phantom_failure(self, username: Any) -> bool:
        """Count a failed sign-in for a name that cannot sign in. True when it "locked".
        Reading the count and writing it back are one transaction, so two requests (or
        two server processes) cannot both read the same count. Raises AccountLocked
        when the name is "locked" by now, exactly as `failure` does for an account."""
        name = self._name(username)
        if name is None:
            return False
        settings = self._settings()
        now = self.store.now()
        with self.store.transaction():
            record = self._phantom(name)
            left = float(record.body.get("locked_until") or 0) - now \
                if record is not None else 0
            if left > 0:
                raise AccountLocked(LOCKED_MESSAGE, retry_after=int(left) + 1)
            attempts = int(record.body.get("failed_attempts") or 0) + 1 \
                if record is not None else 1
            locked = attempts >= settings["lockout_threshold"]
            state = {"name_hash": name_hash(name), "failed_attempts": 0 if locked else attempts,
                     "last_failed_at": now,
                     "locked_until": now + settings["lockout_seconds"] if locked else 0}
            if record is None:
                self.store.create(ATTEMPTS, state, internal=True)
            else:
                self.store.mutate(ATTEMPTS, record.id, lambda body: body.update(state),
                                  internal=True)
        self.purge(now)
        return locked

    def purge(self, now: Optional[float] = None) -> int:
        """Delete counters for made-up names whose lock has run out, and the oldest ones
        beyond the cap. Returns how many went. A counter that is still counting is kept:
        a real account's count does not fade with time either, and the two must not be
        told apart."""
        _register()
        moment = self.store.now() if now is None else now
        gone = 0
        over = self.store.list(ATTEMPTS, {"locked_until": {"gt": 0, "lte": moment}},
                               limit=_PURGE_BATCH)
        for record in over.items:
            self._forget(record.id)
            gone += 1
        extra = self.store.count(ATTEMPTS) - MAX_PHANTOMS
        if extra > 0:
            oldest = self.store.list(ATTEMPTS, None, limit=min(extra, _PURGE_BATCH))
            for record in oldest.items:
                self._forget(record.id)
                gone += 1
        return gone


__all__ = ["Lockout", "LOCKED_MESSAGE", "ATTEMPTS", "MAX_PHANTOMS", "name_hash"]
