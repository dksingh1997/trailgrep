"""Single sign-on with storage: pending logins, just-in-time users, role mapping.

    sso = SingleSignOn(auth, transport)
    url, state = sso.begin_login("okta", "https://trailgrep.example.com/v1/auth/oidc/callback")
    # redirect the browser to url; remember state in a short-lived cookie
    result = sso.finish_login(params, browser_state=cookie_value, ip=ip)
    result.principal, result.session_token

A connection is a record of kind `sso_connections`:

    {"name": "okta", "issuer": "https://example.okta.com", "client_id": "...",
     "client_secret": "env:TRAILGREP_SECRET_OIDC", "default_roles": ["reader"],
     "group_role_map": {"secops": ["analyst"], "detection": ["detection_engineer"]},
     "role_mappings": [{"claim": "department", "value": "security", "roles": ["analyst"]}],
     "require_verified_email": true}

Roles from single sign-on are worked out again at every sign-in and replace the ones
from the sign-in before (`sso_roles` on the user): the default roles, the roles of each
group in `group_role_map`, and the roles of each entry of `role_mappings` whose claim
has that value (or, for a claim that is a list, contains it). So leaving a group takes
the role away at the next sign-in. Roles an administrator gave the user directly are
separate and are not touched.

One role is not taken away like that: `admin`, from the last administrator. A sign-in
that would leave the workspace without an administrator (`FirstRun.loss`) goes
through and keeps `admin` among the roles it writes, and its audit event says so
(`kept_roles`). The role goes at the first sign-in after somebody else holds it.

Users are matched by (issuer, subject) first. A first sign-in may also adopt an existing
account with the same user name when SCIM created it, or, for local accounts, only when
the connection sets `link_local_users: true`.

SAML is not supported: verifying XML signatures safely needs more than the standard
library. Okta, Entra ID and Google all offer OIDC.
"""

import hmac
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.store import NotFoundError, ValidationError

from . import oidc
from . import restorehold
from .errors import AuthError, SsoError
from .http import Transport
from .rbac import Principal

ANONYMOUS = {"id": "anonymous", "type": "anonymous"}
MAX_ROLE_MAPPINGS = 200


def role_mappings_problem(value: Any) -> Optional[str]:
    """Why `role_mappings` of a connection is not usable, or None."""
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > MAX_ROLE_MAPPINGS:
        return "role_mappings must be a list of at most %d entries" % MAX_ROLE_MAPPINGS
    for number, entry in enumerate(value):
        where = "role_mappings[%d]" % number
        if not isinstance(entry, Mapping):
            return "%s must be an object with claim, value and roles" % where
        extra = sorted(key for key in entry if key not in ("claim", "value", "roles"))
        if extra:
            return "%s has an unknown key %s; the keys are claim, value and roles" \
                % (where, extra[0])
        claim = entry.get("claim")
        if not isinstance(claim, str) or not claim.strip() or len(claim) > 200:
            return "%s.claim must be the name of a claim in the ID token" % where
        wanted = entry.get("value")
        if isinstance(wanted, bool) or not isinstance(wanted, (str, int)) or wanted == "":
            return "%s.value must be the text or number the claim has to equal" % where
        roles = entry.get("roles")
        if not isinstance(roles, list) or not roles \
                or not all(isinstance(item, str) and item for item in roles):
            return "%s.roles must be a list of role names" % where
    return None


def _connection_hook(body: Dict[str, Any], ctx: Any) -> None:
    problem = role_mappings_problem(body.get("role_mappings"))
    if problem:
        raise ValidationError(problem, field="role_mappings")
    flag = body.get("require_verified_email")
    if flag is not None and not isinstance(flag, bool):
        raise ValidationError("require_verified_email must be true or false",
                              field="require_verified_email")


def _register_hooks() -> None:
    from trailgrep.store import KINDS, add_validator
    hooks = KINDS["sso_connections"].validators if "sso_connections" in KINDS else None
    if hooks is not None and _connection_hook not in hooks:
        add_validator("sso_connections", _connection_hook)


_register_hooks()


def claim_matches(found: Any, wanted: Any) -> bool:
    """True when a claim has the value a mapping asks for: equal, or for a claim that
    is a list, among its items. Text and numbers are compared as written; `true` and
    `false` in the token match the words."""
    def same(item: Any) -> bool:
        if isinstance(item, bool):
            return str(wanted).lower() == ("true" if item else "false")
        if isinstance(item, (str, int)):
            return str(item) == str(wanted)
        return False
    if isinstance(found, list):
        return any(same(item) for item in found[:1000])
    return same(found)


class SsoResult:
    """A finished sign-in."""

    __slots__ = ("principal", "session_token", "user_id", "created", "roles")

    def __init__(self, principal: Principal, session_token: str, user_id: str,
                 created: bool, roles: List[str]):
        self.principal = principal
        self.session_token = session_token
        self.user_id = user_id
        self.created = created
        self.roles = roles


class SingleSignOn:
    def __init__(self, auth: Any, transport: Optional[Transport] = None,
                 cache: Optional[oidc.ProviderCache] = None):
        self.auth = auth
        self.store = auth.store
        self.transport = transport
        self.cache = cache or oidc.ProviderCache(clock=self.store.now)

    def connections(self) -> List[Dict[str, Any]]:
        """Enabled connections, for the sign-in page: id and name only."""
        return [{"id": record.id, "name": record.body.get("name")}
                for record in self.store.list_all("sso_connections")
                if record.body.get("enabled") is not False]

    def _connection(self, ref: str, reveal: bool = False) -> Any:
        record = self.store.find("sso_connections", ref) \
            or self.store.get_by_unique("sso_connections", ref)
        if record is None or record.body.get("enabled") is False:
            raise SsoError("single sign-on connection %r does not exist or is turned off"
                           % (ref,), "unknown_connection", 404)
        return self.store.reveal("sso_connections", record.id) if reveal else record

    def _not_held(self, kind: str, ident: str, what: str) -> None:
        """Raise `CredentialsHeld` for a connection or an account that came out of a
        backup and waits for an administrator (`trailgrep.auth.restorehold`). A
        connection that was deleted after the backup would otherwise admit, and
        create, whoever its provider names."""
        held = restorehold.refusal(self.store, kind, ident, what)
        if held is not None:
            raise held

    def begin_login(self, connection: str, redirect_uri: str,
                    login_hint: Optional[str] = None,
                    transport: Optional[Transport] = None) -> Tuple[str, str]:
        """Start a sign-in. Returns (URL to redirect the browser to, state).

        connection: the connection's id or name. Put `state` in a short-lived
        `HttpOnly` cookie and pass it back as `browser_state` to `finish_login`; that
        ties the sign-in to the browser that started it.
        """
        record = self._connection(connection)
        now = self.store.now()
        start = oidc.begin_login(record.body, redirect_uri, now,
                                 transport or self.transport, self.cache, login_hint)
        self._purge(now)
        body = start.pending()
        body["connection_id"] = record.id
        self.store.create("sso_logins", body, internal=True)
        return start.url, start.state

    def _purge(self, now: float) -> None:
        stale = self.store.list("sso_logins", {"expires_at": {"lt": now}}, limit=200)
        for record in stale:
            try:
                self.store.delete("sso_logins", record.id)
            except NotFoundError:
                pass

    def finish_login(self, params: Mapping[str, Any], transport: Optional[Transport] = None,
                     browser_state: Optional[str] = None, ip: Optional[str] = None,
                     user_agent: Optional[str] = None) -> SsoResult:
        """Complete a sign-in from the callback's query parameters.

        Returns an `SsoResult` whose `principal` is the signed-in user and whose
        `session_token` goes into the session cookie. Every failure raises SsoError or
        TokenError and is written to the audit outbox. A state value works once.
        """
        who = dict(ANONYMOUS, ip=ip)
        try:
            return self._finish(params, transport or self.transport, browser_state, ip,
                                user_agent)
        except AuthError as err:
            self.store.record_audit(who, "auth.sso", None, "failure",
                                    {"reason": getattr(err, "reason", err.code),
                                     "message": err.message[:200]})
            raise

    def _finish(self, params: Mapping[str, Any], transport: Optional[Transport],
                browser_state: Optional[str], ip: Optional[str],
                user_agent: Optional[str]) -> SsoResult:
        if transport is None:
            raise SsoError("no transport was configured for single sign-on",
                           "bad_configuration", 500)
        state = params.get("state") if isinstance(params, Mapping) else None
        if not isinstance(state, str) or not state:
            raise SsoError("sign-in state is missing; start again", "bad_state", 400)
        if browser_state is not None and not hmac.compare_digest(
                state.encode("utf-8"), str(browser_state).encode("utf-8")):
            raise SsoError("sign-in was started in a different browser; start again",
                           "bad_state", 400)
        pending = self.store.get_by_unique("sso_logins", state, private=True)
        if pending is None:
            raise SsoError("sign-in state is unknown or was already used; start again",
                           "bad_state", 400)
        try:
            self.store.delete("sso_logins", pending.id)
        except NotFoundError:
            raise SsoError("sign-in state was already used; start again", "bad_state", 400)
        connection = self._connection(pending.body["connection_id"], reveal=True)
        now = self.store.now()
        identity = oidc.finish_login(connection.body, pending.body, params, transport,
                                     self.cache, now)
        # Asked once the provider has named somebody, so that only a person it vouches
        # for is told that the connection is held: no account is made or changed.
        self._not_held("sso_connections", connection.id, "single sign-on connection")
        user, created, roles, kept = self._provision(connection, identity)
        token, session = self.auth.sessions.create(user.id, "sso", ip, user_agent)
        principal = Principal("user", user_id=user.id, username=user.body.get("username"),
                              session_id=session.id, via="sso", ip=ip,
                              display_name=user.body.get("display_name"))
        detail = {"via": "sso", "connection": connection.id, "created": created,
                  "roles": roles}
        if kept:
            # The provider no longer gives these; they stay with the last administrator.
            detail["kept_roles"] = kept
        self.store.record_audit(principal, "auth.login", {"kind": "users", "id": user.id},
                                "success", detail)
        return SsoResult(principal, token, user.id, created, roles)

    def _mapped_roles(self, connection: Mapping[str, Any], groups: List[str],
                      claims: Optional[Mapping[str, Any]] = None) -> List[str]:
        """The roles this sign-in gives: the defaults, the roles of the user's groups,
        and the roles of every `role_mappings` entry whose claim matches. Names that are
        no role (any more) give nothing."""
        names = []  # type: List[str]
        mapping = connection.get("group_role_map") or {}
        wanted = list(connection.get("default_roles") or []) + [
            role for group in groups for role in (mapping.get(group) or [])]
        for entry in connection.get("role_mappings") or []:
            if isinstance(entry, Mapping) and claims is not None \
                    and claim_matches(claims.get(entry.get("claim")), entry.get("value")):
                wanted.extend(entry.get("roles") or [])
        for name in wanted:
            if name not in names and self.auth.access.role(name) is not None:
                names.append(name)
        return names

    def _provision(self, connection: Any,
                   identity: oidc.Identity) -> Tuple[Any, bool, List[str], List[str]]:
        """Find or create the user of this sign-in and write the roles it gives.
        Returns (user, was it created, the roles written, the ones among them that
        the provider no longer gives and that were kept)."""
        settings = connection.body
        if identity.email_verified is False:
            raise SsoError("the identity provider says this email address is not verified",
                           "email_not_verified", 403)
        if settings.get("require_verified_email") is True \
                and identity.email_verified is not True:
            raise SsoError("the identity provider did not say that this email address is "
                           "verified, and this connection requires it",
                           "email_not_verified", 403)
        domains = [item.lower() for item in settings.get("allowed_domains") or []]
        if domains:
            address = identity.email or identity.username
            domain = address.rsplit("@", 1)[1].lower() if "@" in address else ""
            if domain not in domains:
                raise SsoError("accounts from this email domain may not sign in here",
                               "domain_not_allowed", 403)
        link = {"connection_id": connection.id, "issuer": identity.issuer,
                "subject": identity.subject}
        with self.store.transaction():
            # Which of the mapped names are roles is asked in the transaction that
            # writes them on the user. The deletion of a role counts who holds it in
            # a transaction of its own, so no sign-in writes the name of a role that
            # was deleted a moment ago.
            roles = self._mapped_roles(settings, identity.groups, identity.claims)
            matches = self.store.list("users", {"sso.subject": identity.subject,
                                                "sso.issuer": identity.issuer}, limit=2)
            user = matches.items[0] if matches.items else None
            created = False
            if user is None:
                existing = self.store.get_by_unique("users", identity.username)
                if existing is not None:
                    if existing.body.get("type") == "service":
                        raise SsoError("this user name belongs to a service account, which "
                                       "cannot sign in", "account_conflict", 409)
                    linked = existing.body.get("sso") or {}
                    if linked.get("subject"):
                        raise SsoError("this user name already belongs to another "
                                       "single sign-on identity", "account_conflict", 409)
                    if existing.body.get("source", "local") == "local" \
                            and settings.get("link_local_users") is not True:
                        # A name match alone must not hand a local account (the first
                        # administrator, for one) to whoever the provider calls by it.
                        raise SsoError("a local account with this user name exists; an "
                                       "administrator must allow linking", "account_conflict",
                                       409)
                    user = existing
            if user is None:
                if settings.get("jit") is False:
                    raise SsoError("you have no account here; ask an administrator",
                                   "no_account", 403)
                user = self.auth.create_user(
                    identity.username, roles=[], email=identity.email,
                    display_name=identity.display_name, source="sso", sso=link,
                    sso_roles=roles, actor={"id": connection.id, "type": "sso",
                                            "name": settings.get("name")})
                created = True
            if user.body.get("active") is False:
                raise SsoError("this account is disabled", "account_disabled", 403)
            if user.body.get("type") == "service":
                raise SsoError("a service account cannot sign in", "account_conflict", 409)
            # Before anything is written on it: the account of the backup stays as it
            # is, roles and link, until it is released.
            self._not_held("users", user.id, "account")
            mapped = roles

            def as_mapped(body: Dict[str, Any]) -> None:
                body["sso"] = link
                body["sso_roles"] = mapped

            # The last administrator keeps `admin` when the mapping no longer gives it:
            # the look for another one and the write are this one transaction, so of two
            # administrators who sign in at the same moment one keeps the role.
            kept = []  # type: List[str]
            if not created and "admin" not in mapped \
                    and self.auth.firstrun.loss(user.id, as_mapped) is not None:
                kept = ["admin"]
                roles = mapped + kept

            def refresh(body: Dict[str, Any]) -> None:
                body["sso"] = link
                body["sso_roles"] = roles
                if identity.email and not body.get("email"):
                    body["email"] = identity.email
                if identity.display_name and not body.get("display_name"):
                    body["display_name"] = identity.display_name

            if not created and (user.body.get("sso") != link
                                or (user.body.get("sso_roles") or []) != roles):
                user = self.store.mutate("users", user.id, refresh, actor={
                    "id": connection.id, "type": "sso", "name": settings.get("name")})
        return user, created, roles, kept
