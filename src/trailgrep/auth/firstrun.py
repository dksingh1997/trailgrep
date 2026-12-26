"""Claiming a new install: when setup is still required, and what proof it asks for.

    first = FirstRun(auth)
    first.required()                       # True while no person can sign in
    first.status(remote_ip, listen, trust_proxy)   # what the sign-in page is told
    first.check(key, remote_ip, listen, trust_proxy)   # raises SetupRefused, or returns

Setup is required while no person can sign in: there is no active human account with a
password, and no single sign-on connection that could admit someone. The service account
made for `TRAILGREP_ADMIN_API_KEY` and accounts without a password (the demo's users) do not
count, so an install whose owner has only an API key still shows its setup page.

Who may run setup, and so become the first administrator:

- When `TRAILGREP_ADMIN_API_KEY` is configured, only someone who presents that key. Without
  this rule, whoever reached the port first could make themselves administrator of an
  install whose owner believes the key protects it.
- Otherwise the first caller, if they are on the machine itself: the request comes from a
  loopback address, or the server listens on a loopback address only (and does not take
  addresses from a proxy). `TRAILGREP_SETUP_FROM_ANYWHERE=true` lifts this for an install
  that is reached over a trusted network before it has an administrator.

A reverse proxy on the same machine makes every request look local unless the server is
told to trust it (`trust_proxy`). Put an install behind a proxy only with
`TRAILGREP_ADMIN_API_KEY` set.
"""

import hmac
import ipaddress
from typing import Any, Dict, Iterator, Mapping, Optional

from .apikeys import is_key_shaped, key_hash
from .errors import Forbidden

__all__ = ["FirstRun", "SetupRefused", "ADMIN_KEY_ENV", "ANYWHERE_ENV", "is_loopback",
           "listens_on_loopback", "bearer_key"]

ADMIN_KEY_ENV = "TRAILGREP_ADMIN_API_KEY"
ANYWHERE_ENV = "TRAILGREP_SETUP_FROM_ANYWHERE"
_TRUE = ("1", "true", "yes", "on")


class SetupRefused(Forbidden):
    """Setup was asked for without the proof this install needs. `code` says which:
    `bootstrap_key_required`, `bootstrap_key_invalid` or `setup_not_local`. The two
    about the key carry `field: "bootstrap_key"`, so a form can show the message at
    that field; `setup_not_local` is about no field."""

    def __init__(self, message: str, code: str, reason: str):
        Forbidden.__init__(self, message, reason=reason)
        self.code = code
        if code in ("bootstrap_key_required", "bootstrap_key_invalid"):
            self.details["field"] = "bootstrap_key"


def is_loopback(address: Any) -> bool:
    """True for 127.0.0.0/8, ::1 and their IPv4-mapped form. Anything that is not an
    address is not local."""
    if not isinstance(address, str) or not address.strip():
        return False
    text = address.strip().strip("[]").split("%", 1)[0]
    try:
        found = ipaddress.ip_address(text)
    except ValueError:
        return False
    mapped = getattr(found, "ipv4_mapped", None)
    return bool((mapped or found).is_loopback)


def listens_on_loopback(listen: Any) -> bool:
    """True when the address the server binds (`host:port`, `[::1]:port` or a bare host)
    can only be reached from the machine itself."""
    if not isinstance(listen, str) or not listen.strip():
        return False
    text = listen.strip()
    if text.startswith("["):
        host = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:
        host = text.split(":", 1)[0]
    else:
        host = text
    return host.lower() == "localhost" or is_loopback(host)


def bearer_key(authorization: Any) -> Optional[str]:
    """The key of an `Authorization: Bearer <key>` header, or None."""
    if not isinstance(authorization, str):
        return None
    scheme, _, value = authorization.strip().partition(" ")
    return value.strip() if scheme.lower() == "bearer" and value.strip() else None


class FirstRun(object):
    """The rules above, for one `Auth`."""

    def __init__(self, auth: Any, env: Optional[Mapping[str, str]] = None):
        self.auth = auth
        self.store = auth.store
        self._env = env

    # -- what is configured ----------------------------------------------------------

    def _environment(self) -> Mapping[str, str]:
        env = self._env if self._env is not None else getattr(self.store, "env", None)
        return env or {}

    def use_env(self, env: Optional[Mapping[str, str]]) -> None:
        """Read the two variables from this environment from now on (the one the server
        was started with)."""
        if env is not None:
            self._env = env

    def _admin_key_hash(self) -> Optional[str]:
        key = str(self._environment().get(ADMIN_KEY_ENV) or "").strip()
        return key_hash(key) if key and is_key_shaped(key) else None

    def needs_bootstrap_key(self) -> bool:
        """True when `TRAILGREP_ADMIN_API_KEY` is configured: setup asks for that key."""
        return self._admin_key_hash() is not None

    def from_anywhere(self) -> bool:
        raw = str(self._environment().get(ANYWHERE_ENV) or "").strip().lower()
        if raw in _TRUE:
            return True
        return self.auth.settings().get("setup_from_anywhere") is True

    # -- is anyone able to sign in ---------------------------------------------------

    def _humans(self) -> Iterator[Mapping[str, Any]]:
        """The bodies of the active human accounts, read a page at a time so that the
        first match ends the read."""
        cursor = None
        while True:
            page = self.store.list("users", None, limit=200, cursor=cursor, private=True)
            for record in page.items:
                body = record.body
                if body.get("type") != "service" and body.get("active") is not False:
                    yield body
            cursor = page.next_cursor
            if not cursor:
                return

    def _sso_admits(self) -> bool:
        """True when a single sign-on connection could let someone in: one that creates
        accounts on first sign-in, or one with an account it can match."""
        found = [record.body for record in self.store.list_all("sso_connections")
                 if record.body.get("enabled") is not False]
        if not found:
            return False
        if any(body.get("jit") is not False for body in found):
            return True
        link_local = any(body.get("link_local_users") is True for body in found)
        for body in self._humans():
            if (body.get("sso") or {}).get("subject") or link_local \
                    or body.get("source", "local") != "local":
                return True
        return False

    def required(self) -> bool:
        """True while no person can sign in, so the first administrator is still to be
        created."""
        if self._sso_admits():
            return False
        return not any(body.get("password_hash") for body in self._humans())

    # -- who may run it ----------------------------------------------------------------

    def _local(self, remote_ip: Any, listen: Any, trust_proxy: bool) -> bool:
        if is_loopback(remote_ip):
            return True
        # A socket bound to loopback only takes local callers. When addresses come from a
        # proxy header the caller is whoever the proxy says, so that does not hold.
        return listens_on_loopback(listen) and not trust_proxy

    def status(self, remote_ip: Any = None, listen: Any = None,
               trust_proxy: bool = False) -> Dict[str, Any]:
        """What the sign-in page is told: whether setup is required, the proof it needs,
        and whether a request from this address could pass."""
        required = self.required()
        needs_key = required and self.needs_bootstrap_key()
        local_only = required and not needs_key and not self.from_anywhere()
        return {"required": required, "needs_bootstrap_key": needs_key,
                "local_only": local_only,
                "allowed_from_this_address": required and (
                    not local_only or self._local(remote_ip, listen, trust_proxy))}

    def check(self, presented_key: Any = None, remote_ip: Any = None, listen: Any = None,
              trust_proxy: bool = False) -> str:
        """Refuse a setup request that lacks the proof this install needs. Returns the
        proof that was accepted: `bootstrap_key`, `local` or `anywhere`."""
        wanted = self._admin_key_hash()
        if wanted is not None:
            if not isinstance(presented_key, str) or not presented_key.strip():
                raise SetupRefused(
                    "This install is protected by an admin API key. Send the value of "
                    "%s to create the first administrator: as `bootstrap_key`, or in an "
                    "`Authorization: Bearer` header." % ADMIN_KEY_ENV,
                    "bootstrap_key_required", "no bootstrap key was sent")
            if not hmac.compare_digest(key_hash(presented_key.strip()), wanted):
                raise SetupRefused(
                    "That is not the admin API key of this install. Use the value of %s "
                    "the server was started with." % ADMIN_KEY_ENV,
                    "bootstrap_key_invalid", "the bootstrap key was wrong")
            return "bootstrap_key"
        if self.from_anywhere():
            return "anywhere"
        if not self._local(remote_ip, listen, trust_proxy):
            raise SetupRefused(
                "The first administrator can only be created from the machine the server "
                "runs on. Open this page there, or restart the server with %s set and "
                "use that key here, or with %s=true if this network is trusted."
                % (ADMIN_KEY_ENV, ANYWHERE_ENV),
                "setup_not_local", "setup was asked for from another machine")
        return "local"
