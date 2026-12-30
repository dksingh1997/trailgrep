"""API keys.

A key is `tgk_` followed by 32 hexadecimal characters (128 random bits). The key is
returned once, when it is created. The store keeps only its SHA-256 hash and the first
eight characters as a prefix for display. A key belongs to a user and carries a subset
of that user's roles; rights are worked out live, so removing a role from the user also
removes it from the key.

A key is not asked for a second step when it is used: it is for programs. That makes
creating one the moment to be careful. When two-step sign-in is needed for the person
creating a key (they have an authenticator, or the workspace requires one), the session
they create it from must have passed the second step.

Each key remembers when it was last used and from which address (`last_used_at`,
`last_used_ip`), written at most once a minute, or at once when the address changes.

A key may be tied to network ranges (`allowed_cidrs`). A request with the right key from
any other address is refused with 403 `api_key_address_not_allowed` and recorded; the
key's last-use fields are not touched by it. The address is the one the server sees for
the request, which is the forwarded one only when `trust_proxy` is on.

Whoever creates a key can only put into it what they hold themselves (see
`trailgrep.auth.grants`): a key for another account, or a key made with a narrower key,
cannot carry a role that gives more than its maker has.

The stored hash is looked up by value and then compared again with
`hmac.compare_digest`, so the comparison of the secret part takes the same time whatever
the difference.
"""

import hashlib
import hmac
import ipaddress
import re
import secrets
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.store import NotFoundError, ValidationError
from trailgrep.store.records import parse_timestamp, timestamp

from . import restorehold
from . import sessionstate
from .errors import Forbidden, KeyAddressNotAllowed, Unauthenticated
from .grants import deciding
from .rbac import API_KEY, USER, AccessControl, Principal, account_scope

KEY_PREFIX = "tgk_"
KEY_PATTERN = re.compile(r"^tgk_[0-9a-f]{32}\Z")
DISPLAY_PREFIX_CHARS = 8
TOUCH_INTERVAL = 60.0  # seconds between writes of last_used_at for one key
MAX_CIDRS = 50
_GENERIC = "invalid or expired API key"


def new_key() -> str:
    return KEY_PREFIX + secrets.token_hex(16)


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def is_key_shaped(value: Any) -> bool:
    return isinstance(value, str) and KEY_PATTERN.match(value) is not None


def clean_cidrs(value: Any) -> List[str]:
    """`allowed_cidrs` as it is stored: a list of networks in their usual spelling
    (`198.51.100.0/24`, `2001:db8::/32`). A bare address means that one address. Raises
    ValidationError for anything else; an empty list or None means no limit."""
    if value is None:
        return []
    if not isinstance(value, (list, tuple)) or len(value) > MAX_CIDRS:
        raise ValidationError("allowed_cidrs must be a list of at most %d network ranges "
                              "such as 198.51.100.0/24" % MAX_CIDRS, field="allowed_cidrs")
    cleaned = []  # type: List[str]
    for item in value:
        try:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("empty")
            network = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError:
            raise ValidationError(
                "%r is not a network range; write one like 198.51.100.0/24, "
                "2001:db8::/32 or a single address" % (item,), field="allowed_cidrs")
        text = str(network)
        if text not in cleaned:
            cleaned.append(text)
    return cleaned


def address_allowed(cidrs: Any, ip: Any) -> bool:
    """True when `ip` is inside one of the networks, or when there are none. An
    address that cannot be read is never inside. An IPv4 address that arrives in its
    IPv6 form (`::ffff:198.51.100.7`) is compared as the IPv4 address it is."""
    if not cidrs:
        return True
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    for item in cidrs:
        try:
            network = ipaddress.ip_network(str(item), strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            return True
    return False


class ApiKeys:
    def __init__(self, store: Any, access: AccessControl,
                 settings: Callable[[], Dict[str, Any]], ceiling: Any = None):
        self.store = store
        self.access = access
        self._settings = settings
        self.ceiling = ceiling
        #: Gives the hash of the API key of the environment, or None: the one key a
        #: restore never holds (`trailgrep.auth.restorehold`). `Auth` sets it to the
        #: environment the server was started with; without it the store's is asked.
        self.exempt = None  # type: Optional[Callable[[], Optional[str]]]

    def _expiry(self, expires_at: Any, expires_in_days: Optional[float]) -> Optional[str]:
        now = self.store.now()
        when = None  # type: Optional[float]
        if expires_at is not None:
            when = float(expires_at) if isinstance(expires_at, (int, float)) \
                and not isinstance(expires_at, bool) else parse_timestamp(str(expires_at))
        elif expires_in_days is not None:
            if isinstance(expires_in_days, bool) or expires_in_days <= 0:
                raise ValidationError("expires_in_days must be positive",
                                      field="expires_in_days")
            when = now + float(expires_in_days) * 86400
        limit = self._settings()["api_key_max_days"]
        if limit:
            latest = now + limit * 86400
            if when is None:
                when = latest
            elif when > latest + 1:
                raise ValidationError("API keys may live at most %d days here" % limit,
                                      field="expires_at")
        if when is not None and when <= now:
            raise ValidationError("expires_at is in the past", field="expires_at")
        return None if when is None else timestamp(when)

    def create(self, user_id: str, name: str, roles: Optional[Sequence[str]] = None,
               expires_at: Any = None, expires_in_days: Optional[float] = None,
               actor: Any = None, key: Optional[str] = None,
               allowed_cidrs: Any = None) -> Tuple[str, Any]:
        """Create a key for a user. Returns (key, record); the key is shown only here.

        roles: a subset of the roles the user holds now. Left out, the key carries all
        of them. key: only for bootstrapping from TRAILGREP_ADMIN_API_KEY. allowed_cidrs:
        network ranges the key may be used from; left out, any address.

        Everything the key is decided on is read inside the store transaction that
        writes it: the owner and the roles they hold, the session of whoever makes the
        key, the workspace's settings for keys and what the maker may hand out. Each of
        those changes in a transaction as well (a user is disabled or deleted, a role
        is taken away or deleted, a session ends, a setting is changed), so the two
        take turns: the key is made on what the other one left, or the other one finds
        the key there and revokes it or takes the role name off it. A refusal leaves
        nothing but its audit event (`grants.deciding`).
        """
        with deciding(self.store):
            return self._create(user_id, name, roles, expires_at, expires_in_days, actor,
                                key, allowed_cidrs)

    def _refuse(self, actor: Any, target: Any, message: str, reason: str) -> None:
        """Record that a key was refused, and raise the refusal. The event goes with
        the error: the transaction the refusal undoes writes it again
        (`grants.deciding`)."""
        detail = {"permission": "keys:manage", "reason": reason}
        error = Forbidden(message, permission="keys:manage", reason=reason)
        error.audit = (actor, target, detail)  # type: ignore[attr-defined]
        self.store.record_audit(actor, "access.denied", target, "denied", detail)
        raise error

    def _create(self, user_id: str, name: str, roles: Optional[Sequence[str]],
                expires_at: Any, expires_in_days: Optional[float], actor: Any,
                key: Optional[str], allowed_cidrs: Any) -> Tuple[str, Any]:
        """`create`, inside its transaction: every read here is of what is stored now."""
        self._check_second_step(actor)
        user = self.store.get("users", user_id)
        if user.body.get("active") is False:
            raise ValidationError("cannot create a key for a disabled user", field="user_id")
        creator = self._acting_user(actor)
        human = user.body.get("type", "human") != "service"
        for_other = creator is not None and creator != user.id and human
        if for_other and not self._settings()["keys_for_other_people"]:
            self._refuse(
                actor, {"kind": "users", "id": user.id},
                "this workspace does not allow creating an API key for another person; "
                "they create their own, or use a service account",
                "keys_for_other_people is off")
        held = self.access.user_role_names(user.body, user.id)
        if roles is None:
            carried = [name_ for name_ in held if self.access.role(name_) is not None]
        else:
            carried = list(dict.fromkeys(roles))
            extra = [name_ for name_ in carried if name_ not in held]
            if extra:
                raise ValidationError(
                    "an API key can only carry roles its owner holds; not held: %s"
                    % ", ".join(sorted(str(item) for item in extra)), field="roles")
        if self.ceiling is not None:
            # The key is a credential in its maker's hands, whoever it belongs to.
            self.ceiling.check_role_names(
                actor, carried, "create a key for %s that carries the roles %s"
                % (user.body.get("username"), ", ".join(carried)),
                account_scope(user.body), {"kind": "users", "id": user.id})
        cidrs = clean_cidrs(allowed_cidrs)
        if key is None:
            key = new_key()
        elif not is_key_shaped(key):
            raise ValidationError("an API key must be tgk_ followed by 32 hex characters")
        body = {"name": name, "user_id": user_id, "key_hash": key_hash(key),
                "prefix": key[:DISPLAY_PREFIX_CHARS], "roles": carried}
        if cidrs:
            body["allowed_cidrs"] = cidrs
        expiry = self._expiry(expires_at, expires_in_days)
        if expiry:
            body["expires_at"] = expiry
        if creator is not None:
            body["created_by_user_id"] = creator
        record = self.store.create("api_keys", body, actor=actor, internal=True)
        if for_other:
            # What this key does will be recorded under its owner's name. Say plainly
            # who made it, as an event of its own.
            self.store.record_audit(
                actor, "api_key.create_for_other", {"kind": "api_keys", "id": record.id},
                "success", {"owner_id": user.id, "owner": user.body.get("username"),
                            "created_by": creator, "name": name, "roles": carried})
        return key, record

    @staticmethod
    def _acting_user(actor: Any) -> Optional[str]:
        """The person behind whoever creates a key: the user of a session, and for an
        API key the person who made that key, else its owner. None for the server."""
        if not isinstance(actor, Principal) or actor.kind not in (USER, API_KEY):
            return None
        return getattr(actor, "key_created_by", None) or actor.user_id

    def creator_of(self, record: Any) -> Optional[str]:
        """The user id of whoever made a key, or None when the server did (the
        bootstrap key) or nobody can tell. A key made with another key belongs to the
        person behind that key."""
        stored = record.body.get("created_by_user_id")
        if isinstance(stored, str) and stored:
            return stored
        current = getattr(record, "created_by", None)
        for _ in range(8):                  # keys that made keys: a short chain, never a loop
            if not isinstance(current, str) or not current.startswith("key_"):
                break
            parent = self.store.find("api_keys", current)
            if parent is None:
                return current              # that key is gone; its id is all that is left
            stored = parent.body.get("created_by_user_id")
            if isinstance(stored, str) and stored:
                return stored
            made_by = getattr(parent, "created_by", None)
            if not isinstance(made_by, str) or not made_by.startswith("key_"):
                return made_by if isinstance(made_by, str) and made_by.startswith("usr_") \
                    else parent.body.get("user_id")
            current = made_by
        return current if isinstance(current, str) and current.startswith("usr_") else None

    def attribution(self, record: Any, names: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
        """Who made a key, for the key list: the id, the name, and whether that is
        someone other than its owner."""
        creator = self.creator_of(record)
        owner = record.body.get("user_id")
        name = (names or {}).get(creator) if creator else None
        if creator and name is None and creator.startswith("usr_"):
            user = self.store.find("users", creator)
            if user is not None:
                name = user.body.get("email") or user.body.get("username")
        other = bool(creator) and creator != owner
        return {"created_by_id": creator, "created_by_name": name,
                "created_by_other": other,
                "created_by_note": "created by %s" % (name or creator) if other else None}

    def _check_second_step(self, actor: Any) -> None:
        """Refuse to create a key from a session that should have passed two-step
        sign-in and did not. Anything that is not a person's session (the bootstrap, an
        API key that may manage keys) is not asked."""
        if not isinstance(actor, Principal) or actor.kind != USER or not actor.session_id:
            return
        session = self.store.find("sessions", actor.session_id)
        if session is not None and (
                sessionstate.passed_mfa(session.body)
                or not sessionstate.mfa_needed(self.store, actor.user_id, self._settings())):
            return
        self._refuse(actor, None,
                     "creating an API key needs a session that passed two-step sign-in; "
                     "sign in again and enter the code from your authenticator app",
                     "session has ended" if session is None else
                     "the session did not pass two-step sign-in")

    def authenticate(self, key: Any, ip: Optional[str] = None) -> Principal:
        """The principal behind an API key. Raises Unauthenticated otherwise.

        The error never says why: a malformed, unknown, revoked or expired key and a
        disabled owner all look the same to the caller. The audit event has the reason.
        One refusal does say why, to the holder of a key that is otherwise good: a key
        that is held since a restore (`CredentialsHeld`, see `restorehold`).
        """
        reason = None  # type: Optional[str]
        record = None
        if not is_key_shaped(key):
            reason = "malformed"
        else:
            wanted = key_hash(key)
            record = self.store.get_by_unique("api_keys", wanted, private=True)
            if record is None or not hmac.compare_digest(
                    str(record.body.get("key_hash", "")), wanted):
                reason, record = "unknown", None
        user = None
        if record is not None:
            expires = record.body.get("expires_at")
            if expires is not None and parse_timestamp(expires) <= self.store.now():
                reason = "expired"
            else:
                user = self.store.find("users", record.body.get("user_id"))
                if user is None or user.body.get("active") is False:
                    reason = "owner is disabled or deleted"
        if reason is not None or record is None or user is None:
            detail = {"reason": reason or "unknown"}
            if isinstance(key, str) and key.startswith(KEY_PREFIX):
                detail["prefix"] = key[:DISPLAY_PREFIX_CHARS]
            if record is not None:
                detail["key_id"] = record.id
            self.store.record_audit({"id": "anonymous", "type": "anonymous", "ip": ip},
                                    "auth.api_key", outcome="failure", detail=detail)
            raise Unauthenticated(_GENERIC)
        # The right key of an account that is there: asked last, so that only its
        # holder learns that it is held and how that ends.
        held = restorehold.refusal(self.store, "api_keys", record.id, "API key",
                                   (self.exempt() or "") if self.exempt is not None else None)
        if held is not None:
            self.store.record_audit(
                {"id": "anonymous", "type": "anonymous", "ip": ip}, "auth.api_key",
                outcome="failure", detail={"reason": held.reason, "key_id": record.id,
                                           "prefix": record.body.get("prefix")})
            raise held
        cidrs = record.body.get("allowed_cidrs")
        if cidrs and not address_allowed(cidrs, ip):
            shown = str(ip)[:64] if ip else "an unknown address"
            self.store.record_audit(
                {"id": record.id, "type": API_KEY, "name": user.body.get("username"),
                 "user_id": user.id, "key_id": record.id, "ip": ip, "via": "api_key"},
                "auth.api_key", {"kind": "api_keys", "id": record.id}, "denied",
                {"reason": "address not allowed", "key_id": record.id,
                 "prefix": record.body.get("prefix"), "ip": shown})
            raise KeyAddressNotAllowed(
                "This API key may not be used from %s. It is limited to certain network "
                "ranges; whoever manages the key can see and change them." % shown,
                reason="address not allowed")
        now = self.store.now()
        last = record.body.get("last_used_at")
        moved = bool(ip) and record.body.get("last_used_ip") != str(ip)[:64]
        if last is None or moved or now - parse_timestamp(last) >= TOUCH_INTERVAL:
            changes = {"last_used_at": timestamp(now)}
            if ip:
                changes["last_used_ip"] = str(ip)[:64]
            # Not worth a wait: a key that cannot be marked as used is still valid.
            self.store.touch("api_keys", record.id, changes, wait=False)
        creator = self.creator_of(record)
        return Principal(API_KEY, user_id=user.id, username=user.body.get("username"),
                         key_id=record.id, via="api_key", ip=ip,
                         display_name=user.body.get("display_name"),
                         key_created_by=creator if creator and creator != user.id else None)

    def revoke(self, key_id: str, actor: Any = None, reason: str = "revoked") -> bool:
        """Delete a key. It stops working at once. False when it was already gone."""
        try:
            self.store.delete("api_keys", key_id, actor=actor, detail={"reason": reason})
            return True
        except NotFoundError:
            return False

    def revoke_all(self, user_id: str, actor: Any = None, reason: str = "revoked") -> int:
        """Delete every key of a user."""
        ended = 0
        with self.store.transaction():
            for record in self.store.list_all("api_keys", {"user_id": user_id}):
                ended += self.revoke(record.id, actor, reason)
        return ended

    def list_for(self, user_id: str) -> List[Any]:
        return self.store.list_all("api_keys", {"user_id": user_id})

    def unused(self, records: Sequence[Any], days: float) -> List[Any]:
        """The keys among `records` that nobody has used for `days` days: last used
        longer ago than that, or never used and created longer ago than that."""
        limit = self.store.now() - float(days) * 86400
        stale = []
        for record in records:
            seen = record.body.get("last_used_at") or record.created_at
            try:
                when = parse_timestamp(str(seen))
            except Exception:
                when = 0.0
            if when <= limit:
                stale.append(record)
        return stale

    def more(self, record: Any) -> Dict[str, Any]:
        """What the key views add to the plain record: where it was last used from, the
        ranges it is limited to, whether it has run out, whether its owner is a service
        account and who made it."""
        body = record.body
        expires = body.get("expires_at")
        try:
            expired = expires is not None and parse_timestamp(str(expires)) <= self.store.now()
        except Exception:
            expired = True
        owner = self.store.find("users", body.get("user_id"))
        return {"last_used_from": body.get("last_used_ip"),
                "allowed_cidrs": list(body.get("allowed_cidrs") or []),
                "expired": expired,
                "service_account": owner is not None and owner.body.get("type") == "service"}
