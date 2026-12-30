"""Claiming a new install: when setup is still required, and what proof it asks for.

    first = FirstRun(auth)
    first.required()                       # True while no person can sign in
    first.status(remote_ip, listen, trust_proxy)   # what the sign-in page is told
    first.check(key, remote_ip, listen, trust_proxy)   # raises SetupRefused, or returns

Setup is required while no person can sign in: there is no active human account with a
password, and no single sign-on connection that could admit someone. The service account
made for `TRAILGREP_ADMIN_API_KEY` and accounts without a password (the demo's users) do not
count, so an install whose owner has only an API key still shows its setup page. That
page asks for the key. Without the variable, a workspace that still has an administrator
(a service account with the `admin` role and a key that works) is not a new install:
setup stays closed, and the holder of that key creates the people.

One rule says who counts, `FirstRun.can_act_as`: an account counts when somebody can act
as it. A disabled account does not; a service account without a key that works does not;
a person with no password and no single sign-on link does not. The setup check here and
the check that keeps a last administrator both ask this rule, so an account that keeps
the `admin` role and that nobody can use (the account of a bootstrap key that was
revoked) is "another administrator" for neither.

What a change must leave is said in one place too, for every way an administrator can
go: the API, SCIM, a sign-in through single sign-on, a role mapping, a connection.

    first.loss(user_id)            # before a change to one account: what would be lost
    with first.keeping([user_id]):     # around a change: undone when something is lost
        ...

- an administrator: an account with the `admin` role that somebody can act as;
- a person among the administrators, where there is one: a service account with the
  role does not stand in for the last person who holds it;
- somebody who can sign in, so that first-run setup does not open again on a
  workspace that is in use.

The last two do not apply on a server that runs with `TRAILGREP_ADMIN_API_KEY`: setup
then asks for that key, so it opens for its holder only, and that way back in stays.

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

import copy
import hmac
import ipaddress
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence

from trailgrep.store.records import parse_timestamp

from .apikeys import is_key_shaped, key_hash
from .errors import Forbidden, LastAdministrator

__all__ = ["FirstRun", "SetupRefused", "ADMIN_KEY_ENV", "ANYWHERE_ENV", "is_loopback",
           "listens_on_loopback", "names_this_server", "bearer_key", "ADMINISTRATOR",
           "PERSON", "SETUP"]

ADMIN_KEY_ENV = "TRAILGREP_ADMIN_API_KEY"
ANYWHERE_ENV = "TRAILGREP_SETUP_FROM_ANYWHERE"
_TRUE = ("1", "true", "yes", "on")

#: What a change may not take away (`FirstRun.loss`, `LastAdministrator.lost`).
ADMINISTRATOR, PERSON, SETUP = "administrator", "person", "setup"
_REFUSED = {
    ADMINISTRATOR: "This change would leave the workspace without an administrator: "
                   "nobody else holds the admin role and can act. Give another user "
                   "the admin role first.",
    PERSON: "This change would leave the workspace without a person who is an "
            "administrator: only service accounts would hold the admin role. Give "
            "another person the admin role first.",
    SETUP: "This change would leave nobody who can sign in, so first-run setup would "
           "open again. Give another person an account first."}


class _Account(object):
    """An account as it would be after a change: the id it has, the body it would
    have. Enough of a record for `FirstRun.can_act_as` and the role lookup."""

    __slots__ = ("id", "body")

    def __init__(self, ident: str, body: Dict[str, Any]):
        self.id = ident
        self.body = body


def _is_person(record: Any) -> bool:
    return record.body.get("type") != "service"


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


def _host_of(text: Any) -> Optional[str]:
    """The host of a `Host` header, of a listen address or of a URL's authority, in
    lower case and without the port, the brackets of an IPv6 address and a final dot.
    None for text that is not one host: empty, with a path, a user, a comma, a space."""
    if not isinstance(text, str):
        return None
    text = text.strip().lower()
    if not text or any(mark in text for mark in "/@,\\ \t?#"):
        return None
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or (text[end + 1:] and not text[end + 1:].startswith(":")):
            return None
        host, port = text[1:end], text[end + 2:]
    elif text.count(":") == 1:
        host, port = text.split(":")
    else:
        host, port = text, ""           # a name, an IPv4 address, or a bare IPv6 address
    if port and not port.isdigit():
        return None
    host = host[:-1] if host.endswith(".") else host
    return host or None


def names_this_server(host: Any, listen: Any = None, public_url: Any = None) -> bool:
    """True when the `Host` a request was sent to is a name of this server, as far as
    the server can know its names: `localhost`, a loopback address, the host it listens
    on when that is one host and not every address, and the host of its public URL.

    A browser sends the request of a page to whatever name the page was opened under.
    A page of another site can point a name of its own at 127.0.0.1, and its requests
    then come from this machine with an `Origin` that equals their `Host`: the caller's
    address and the same-site check both pass. The name does not: it is the other
    site's. A request without the header is not a browser's, and passes."""
    if host is None:
        return True
    sent = _host_of(host)
    if sent is None:
        return False
    if sent == "localhost" or is_loopback(sent):
        return True
    names = []
    bound = _host_of(listen)
    if bound and bound not in ("0.0.0.0", "::", "*"):
        names.append(bound)
    if isinstance(public_url, str) and "://" in public_url:
        names.append(_host_of(public_url.split("://", 1)[1].split("/", 1)[0].rsplit("@", 1)[-1]))
    return sent in [name for name in names if name]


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

    def admin_key_hash(self) -> Optional[str]:
        """The hash of the key in `TRAILGREP_ADMIN_API_KEY`, or None when the variable is
        not set or holds no key."""
        return self._admin_key_hash()

    def needs_bootstrap_key(self) -> bool:
        """True when `TRAILGREP_ADMIN_API_KEY` is configured: setup asks for that key."""
        return self._admin_key_hash() is not None

    def from_anywhere(self) -> bool:
        raw = str(self._environment().get(ANYWHERE_ENV) or "").strip().lower()
        if raw in _TRUE:
            return True
        return self.auth.settings().get("setup_from_anywhere") is True

    # -- is anyone able to sign in ---------------------------------------------------

    def _humans(self) -> Iterator[Any]:
        """The active human accounts, private fields included, read a page at a time so
        that the first match ends the read."""
        cursor = None
        while True:
            page = self.store.list("users", None, limit=200, cursor=cursor, private=True)
            for record in page.items:
                body = record.body
                if body.get("type") != "service" and body.get("active") is not False:
                    yield record
            cursor = page.next_cursor
            if not cursor:
                return

    def _connections(self) -> Dict[str, Any]:
        """What the enabled single sign-on connections can do: is there one (`any`),
        does one create accounts on first sign-in (`jit`), does one match local
        accounts (`link_local`), and which providers they trust (`issuers`)."""
        found = [record.body for record in self.store.list_all("sso_connections")
                 if record.body.get("enabled") is not False]
        return {"any": bool(found),
                "jit": any(body.get("jit") is not False for body in found),
                "link_local": any(body.get("link_local_users") is True for body in found),
                "issuers": frozenset(body.get("issuer") for body in found)}

    def can_act_as(self, record: Any, connections: Optional[Mapping[str, Any]] = None,
                   without_key: Optional[str] = None) -> bool:
        """True when somebody can act as this account. `record` is a user read with
        `private=True` (the password hash is a private field).

        - A disabled account: nobody.
        - A service account: whoever holds one of its API keys that has not expired.
          `without_key` leaves one key out, to ask what holds once it is revoked.
        - A person: whoever knows the password, or signs in through an enabled single
          sign-on connection that this account is linked to or would be matched by.
          An account that is linked to a provider gets in through a connection to
          that provider and through no other: a sign-in finds it by the provider and
          the subject, and a second provider is refused the user name. A person's API
          keys do not count: they end when the person cannot sign in to make another
          one, and first-run setup does not count them either.
        """
        body = record.body
        if body.get("active") is False:
            return False
        if body.get("type") == "service":
            now = self.store.now()
            for key in self.store.list_all("api_keys", {"user_id": record.id}):
                expires = key.body.get("expires_at")
                if key.id != without_key and (expires is None
                                              or parse_timestamp(expires) > now):
                    return True
            return False
        if body.get("password_hash"):
            return True
        found = self._connections() if connections is None else connections
        linked = body.get("sso") or {}
        if linked.get("subject"):
            return linked.get("issuer") in found["issuers"]
        return bool(found["any"] and (found["link_local"]
                                      or body.get("source", "local") != "local"))

    def administrators(self, without: Optional[str] = None,
                       without_key: Optional[str] = None) -> List[Any]:
        """The accounts that hold the `admin` role and that somebody can act as: who
        can administer the workspace now. `without` leaves one account out and
        `without_key` one API key, to ask who is left after a change. Call it inside
        the transaction of that change."""
        connections = self._connections()
        return [record for record in self.store.list_all("users", private=True)
                if record.id != without and self._administers(record, connections,
                                                               without_key)]

    def is_administrator(self, user_id: Any, without_key: Optional[str] = None) -> bool:
        """True when this account holds the `admin` role and somebody can act as it."""
        record = self.store.find("users", user_id, private=True) \
            if isinstance(user_id, str) and user_id else None
        return record is not None and self._administers(record, self._connections(),
                                                        without_key)

    def _administers(self, record: Any, connections: Mapping[str, Any],
                     without_key: Optional[str]) -> bool:
        return "admin" in self.auth.access.user_role_names(record.body, record.id) \
            and self.can_act_as(record, connections, without_key)

    def required(self, without: Optional[str] = None) -> bool:
        """True while no person can sign in, so the first administrator is still to be
        created. `without` leaves one account out, to ask what holds once it is deleted
        or disabled."""
        connections = self._connections()
        if connections["jit"]:
            return False  # a connection that creates accounts on first sign-in
        if any(self.can_act_as(record, connections) for record in self._humans()
               if record.id != without):
            return False
        # Nobody can sign in. With the admin key configured its holder is the owner, and
        # setup asks for that key. Without it, a workspace that still has an
        # administrator (a service account with a key that works) is not a new install:
        # the first caller on the machine must not become its administrator.
        return self.needs_bootstrap_key() or not self.administrators(without=without)

    # -- what a change must leave ------------------------------------------------------

    def _without(self, people_went: bool, left: Sequence[Any]) -> Optional[str]:
        """What is missing when `left` are the administrators after a change that took
        at least one away (`people_went`: a person was among those who went)."""
        if not left:
            return ADMINISTRATOR
        if people_went and not self.needs_bootstrap_key() \
                and not any(_is_person(record) for record in left):
            return PERSON
        return None

    def loss(self, user_id: Any,
             change: Optional[Callable[[Dict[str, Any]], None]] = None) -> Optional[str]:
        """What the workspace would be left without by a change to one account:
        `administrator`, `person`, `setup` (see the top of this module), or None. Ask
        inside the transaction of the change, before the change is made.

        Without `change` the account goes: it is deleted or disabled. With it, `change`
        edits a copy of the stored account into what it is about to become, and the
        answer is about the roles only: an account that holds the `admin` role some
        other way afterwards (a role from single sign-on, from SCIM or from a group,
        when the role is taken out of the ones it was given directly) loses nothing.
        """
        record = self.store.find("users", user_id, private=True) \
            if isinstance(user_id, str) and user_id else None
        if record is None:
            return None
        connections = self._connections()
        after = None
        if change is not None:
            body = copy.deepcopy(record.body)
            change(body)
            after = _Account(record.id, body)
        if self._administers(record, connections, None) and not (
                after is not None and self._administers(after, connections, None)):
            lost = self._without(_is_person(record), self.administrators(without=record.id))
            if lost is not None:
                return lost
        if change is None and not self.needs_bootstrap_key() and not self.required() \
                and self.required(without=record.id):
            return SETUP
        return None

    @contextmanager
    def keeping(self, user_ids: Optional[Sequence[str]] = None) -> Iterator[None]:
        """Run a change and undo it when it leaves the workspace without what it must
        keep (see `loss`): the block is one store transaction, the look after the
        change is its last statement, and `LastAdministrator` undoes all of it.

        For a change whose effect is only known once it is made: a write through SCIM
        (`user_ids`: the accounts it can take something from), or one that can reach
        any account, a role mapping or a connection (`user_ids` left out). With the
        accounts named, the others are read only when one of the named ones was an
        administrator before the change and is none after it."""
        with self.store.transaction():
            if user_ids is None:
                before = self.administrators()
                closed = not self.required()
                yield
                lost = None
                if before:
                    left = self.administrators()
                    lost = self._without(any(_is_person(record) for record in before)
                                         and not any(_is_person(record) for record in left),
                                         left)
                if lost is None and closed and not self.needs_bootstrap_key() \
                        and self.required():
                    lost = SETUP
            else:
                connections = self._connections()
                admins = {}  # type: Dict[str, bool]
                signers = []  # type: List[str]
                for ident in dict.fromkeys(user_ids):
                    record = self.store.find("users", ident, private=True)
                    if record is None:
                        continue
                    if self._administers(record, connections, None):
                        admins[ident] = _is_person(record)
                    if _is_person(record) and self.can_act_as(record, connections):
                        signers.append(ident)   # so setup was closed before the change
                yield
                lost = None
                went = [ident for ident in admins if not self.is_administrator(ident)]
                if went:
                    lost = self._without(any(admins[ident] for ident in went),
                                         self.administrators())
                if lost is None and not self.needs_bootstrap_key() \
                        and any(not self._signs_in(ident) for ident in signers) \
                        and self.required():
                    lost = SETUP
            if lost is not None:
                raise LastAdministrator(_REFUSED[lost], lost)

    def _signs_in(self, user_id: str) -> bool:
        record = self.store.find("users", user_id, private=True)
        return record is not None and _is_person(record) and self.can_act_as(record)

    # -- who may run it ----------------------------------------------------------------

    def _local(self, remote_ip: Any, listen: Any, trust_proxy: bool) -> bool:
        if is_loopback(remote_ip):
            return True
        # A socket bound to loopback only takes local callers. When addresses come from a
        # proxy header the caller is whoever the proxy says, so that does not hold.
        return listens_on_loopback(listen) and not trust_proxy

    def status(self, remote_ip: Any = None, listen: Any = None,
               trust_proxy: bool = False, host: Any = None,
               public_url: Any = None) -> Dict[str, Any]:
        """What the sign-in page is told: whether setup is required, the proof it needs,
        and whether a request from this address could pass."""
        required = self.required()
        needs_key = required and self.needs_bootstrap_key()
        local_only = required and not needs_key and not self.from_anywhere()
        return {"required": required, "needs_bootstrap_key": needs_key,
                "local_only": local_only,
                "allowed_from_this_address": required and (
                    not local_only or (self._local(remote_ip, listen, trust_proxy)
                                       and names_this_server(host, listen, public_url)))}

    def check(self, presented_key: Any = None, remote_ip: Any = None, listen: Any = None,
              trust_proxy: bool = False, host: Any = None, public_url: Any = None) -> str:
        """Refuse a setup request that lacks the proof this install needs. Returns the
        proof that was accepted: `bootstrap_key`, `local` or `anywhere`.

        host: the `Host` header of the request. Being on the machine is a proof only
        for a request that was sent to a name of this server (`names_this_server`)."""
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
        if not names_this_server(host, listen, public_url):
            raise SetupRefused(
                "The first administrator can only be created under a name of this "
                "server. Open this page as http://localhost or http://127.0.0.1 with the "
                "server's port, on the machine the server runs on; or restart the "
                "server with %s set and use that key here." % ADMIN_KEY_ENV,
                "setup_not_local", "setup was asked for under a host name that is not "
                                   "this server's")
        return "local"
