"""OpenID Connect single sign-on: authorization code flow with PKCE.

The protocol steps are pure functions that take the connection settings and an injected
transport; nothing here opens a socket:

    start = begin_login(connection, redirect_uri, now)        # URL to send the browser to
    identity = finish_login(connection, start.pending(), params, transport, jwks, now)

`trailgrep.auth.sso.SingleSignOn` wraps them with storage: it keeps the pending login,
creates or updates the user and starts a session.

Checks made in `finish_login`: the `state` matches the pending login (constant time),
the provider returned no error, the code is exchanged with the PKCE verifier, and the ID
token passes `trailgrep.auth.jwt.verify_id_token` (signature, issuer, audience, expiry,
nonce).
"""

import base64
import hashlib
import hmac
import secrets
import threading
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional

from .errors import SsoError, TokenError
from .http import HttpRequest, Transport, response_json
from .jwt import b64url_encode, verify_id_token

DEFAULT_SCOPES = ("openid", "email", "profile")
PENDING_SECONDS = 600
DISCOVERY_PATH = "/.well-known/openid-configuration"


def _https(url: Any, what: str) -> str:
    if not isinstance(url, str) or not url.startswith("https://"):
        raise SsoError("%s must be an https URL" % what, "bad_configuration", 500)
    return url


def _get_json(transport: Transport, url: str, what: str) -> Dict[str, Any]:
    try:
        response = transport(HttpRequest("GET", url, {"Accept": "application/json"}))
    except Exception as err:
        raise SsoError("could not reach the identity provider for %s: %s" % (what, err),
                       "provider_unreachable", 502)
    if getattr(response, "status", 0) != 200:
        raise SsoError("identity provider returned %s for %s"
                       % (getattr(response, "status", "no status"), what),
                       "provider_error", 502)
    try:
        value = response_json(response)
    except ValueError:
        raise SsoError("identity provider sent an unreadable %s" % what, "provider_error", 502)
    if not isinstance(value, dict):
        raise SsoError("identity provider sent an unreadable %s" % what, "provider_error", 502)
    return value


class ProviderCache:
    """Caches discovery documents and signing keys fetched through a transport.

    Keys are refreshed when they are older than `ttl` seconds, and at most once per
    `min_refresh` seconds when a token names a key that is not in the cache (providers
    rotate keys). The floor stops a flood of bad tokens from causing a flood of fetches.
    """

    def __init__(self, ttl: float = 3600.0, min_refresh: float = 60.0,
                 clock: Callable[[], float] = time.time):
        self.ttl = ttl
        self.min_refresh = min_refresh
        self.clock = clock
        self._lock = threading.Lock()
        self._entries = {}  # type: Dict[str, Any]

    def _cached(self, key: str, load: Callable[[], Any], force: bool) -> Any:
        with self._lock:
            entry = self._entries.get(key)
            now = self.clock()
            if entry is not None:
                age = now - entry[0]
                if (not force and age < self.ttl) or (force and age < self.min_refresh):
                    return entry[1]
            value = load()
            self._entries[key] = (now, value)
            return value

    def metadata(self, issuer: str, transport: Transport) -> Dict[str, Any]:
        """The provider's discovery document. Its `issuer` must equal the configured one."""
        base = _https(issuer, "issuer").rstrip("/")

        def load() -> Dict[str, Any]:
            document = _get_json(transport, base + DISCOVERY_PATH, "discovery")
            if document.get("issuer") != issuer:
                raise SsoError("discovery document is for a different issuer",
                               "bad_configuration", 502)
            return document

        return self._cached("meta:" + issuer, load, False)

    def keys(self, jwks_uri: str, transport: Transport, force: bool = False) -> List[Dict[str, Any]]:
        """The provider's signing keys (the `keys` array of its JWKS)."""
        uri = _https(jwks_uri, "jwks_uri")

        def load() -> List[Dict[str, Any]]:
            document = _get_json(transport, uri, "signing keys")
            keys = document.get("keys")
            if not isinstance(keys, list):
                raise SsoError("identity provider sent no signing keys", "provider_error", 502)
            return [key for key in keys if isinstance(key, dict)]

        return self._cached("jwks:" + uri, load, force)


class LoginStart:
    """What `begin_login` returns. Send the browser to `url`; keep the rest server-side."""

    __slots__ = ("url", "state", "nonce", "code_verifier", "redirect_uri", "expires_at")

    def __init__(self, url: str, state: str, nonce: str, code_verifier: str,
                 redirect_uri: str, expires_at: float):
        self.url = url
        self.state = state
        self.nonce = nonce
        self.code_verifier = code_verifier
        self.redirect_uri = redirect_uri
        self.expires_at = expires_at

    def pending(self) -> Dict[str, Any]:
        return {"state": self.state, "nonce": self.nonce, "code_verifier": self.code_verifier,
                "redirect_uri": self.redirect_uri, "expires_at": self.expires_at}


class Identity:
    """A verified sign-in: who the provider says this is."""

    __slots__ = ("issuer", "subject", "username", "email", "email_verified",
                 "display_name", "groups", "claims")

    def __init__(self, claims: Mapping[str, Any], username: str, groups: List[str]):
        self.claims = dict(claims)
        self.issuer = claims["iss"]
        self.subject = claims["sub"]
        self.username = username
        email = claims.get("email")
        self.email = email if isinstance(email, str) and "@" in email else None
        self.email_verified = claims.get("email_verified")
        name = claims.get("name")
        self.display_name = name if isinstance(name, str) and name else None
        self.groups = groups


def endpoints(connection: Mapping[str, Any], transport: Optional[Transport],
              cache: Optional[ProviderCache]) -> Dict[str, str]:
    """Authorization, token and key endpoints: from the connection when all three are
    set, otherwise from the provider's discovery document."""
    names = ("authorization_endpoint", "token_endpoint", "jwks_uri")
    found = {name: connection.get(name) for name in names}
    if not all(found.values()):
        if transport is None or cache is None:
            raise SsoError("connection has no endpoints and discovery is not available",
                           "bad_configuration", 500)
        document = cache.metadata(connection["issuer"], transport)
        for name in names:
            found[name] = found[name] or document.get(name)
    return {name: _https(found[name], name) for name in names}


def pkce_challenge(code_verifier: str) -> str:
    return b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())


def begin_login(connection: Mapping[str, Any], redirect_uri: str, now: float,
                transport: Optional[Transport] = None,
                cache: Optional[ProviderCache] = None,
                login_hint: Optional[str] = None) -> LoginStart:
    """Build the provider URL for a new sign-in, with fresh state, nonce and PKCE."""
    if not isinstance(redirect_uri, str) or not (
            redirect_uri.startswith("https://") or redirect_uri.startswith("http://localhost")
            or redirect_uri.startswith("http://127.0.0.1")):
        raise SsoError("redirect_uri must be https (http is allowed for localhost only)",
                       "bad_configuration", 500)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    query = {
        "response_type": "code", "client_id": connection["client_id"],
        "redirect_uri": redirect_uri,
        "scope": " ".join(connection.get("scopes") or DEFAULT_SCOPES),
        "state": state, "nonce": nonce,
        "code_challenge": pkce_challenge(code_verifier), "code_challenge_method": "S256",
    }
    if login_hint:
        query["login_hint"] = login_hint
    base = endpoints(connection, transport, cache)["authorization_endpoint"]
    url = base + ("&" if "?" in base else "?") + urllib.parse.urlencode(query)
    return LoginStart(url, state, nonce, code_verifier, redirect_uri, now + PENDING_SECONDS)


def _exchange(connection: Mapping[str, Any], pending: Mapping[str, Any], code: str,
              token_endpoint: str, transport: Transport) -> Dict[str, Any]:
    form = {"grant_type": "authorization_code", "code": code,
            "redirect_uri": pending["redirect_uri"], "code_verifier": pending["code_verifier"],
            "client_id": connection["client_id"]}
    headers = {"Content-Type": "application/x-www-form-urlencoded",
               "Accept": "application/json"}
    secret = connection.get("client_secret")
    if secret:
        if connection.get("token_auth_method") == "client_secret_post":
            form["client_secret"] = secret
        else:
            pair = "%s:%s" % (urllib.parse.quote(connection["client_id"], safe=""),
                              urllib.parse.quote(secret, safe=""))
            headers["Authorization"] = "Basic " + base64.b64encode(
                pair.encode("utf-8")).decode("ascii")
    request = HttpRequest("POST", token_endpoint, headers,
                          urllib.parse.urlencode(form).encode("ascii"))
    try:
        response = transport(request)
    except Exception as err:
        raise SsoError("could not reach the identity provider's token endpoint: %s" % err,
                       "provider_unreachable", 502)
    try:
        value = response_json(response)
    except ValueError:
        value = None
    if getattr(response, "status", 0) != 200 or not isinstance(value, dict):
        code_text = value.get("error") if isinstance(value, dict) else None
        raise SsoError("identity provider refused the sign-in code%s"
                       % (" (%s)" % str(code_text)[:80] if code_text else ""),
                       "code_exchange_failed", 401)
    return value


def finish_login(connection: Mapping[str, Any], pending: Mapping[str, Any],
                 params: Mapping[str, Any], transport: Transport,
                 cache: Optional[ProviderCache], now: float,
                 leeway: float = 60.0) -> Identity:
    """Complete a sign-in from the callback parameters. Returns the verified identity.

    connection: the SSO connection with its client secret resolved. pending: what
    `begin_login` produced for this browser. params: the callback query parameters.
    Raises SsoError or TokenError; neither message contains a secret or a token.
    """
    state = params.get("state")
    if not isinstance(state, str) or not isinstance(pending.get("state"), str) \
            or not hmac.compare_digest(state.encode("utf-8"), pending["state"].encode("utf-8")):
        raise SsoError("sign-in state does not match; start again", "bad_state", 400)
    if float(pending.get("expires_at") or 0) <= now:
        raise SsoError("sign-in took too long; start again", "state_expired", 400)
    if params.get("error"):
        raise SsoError("identity provider reported: %s" % str(params["error"])[:80],
                       "provider_denied", 401)
    code = params.get("code")
    if not isinstance(code, str) or not code or len(code) > 4096:
        raise SsoError("identity provider sent no sign-in code", "missing_code", 400)
    cache = cache or ProviderCache()
    urls = endpoints(connection, transport, cache)
    tokens = _exchange(connection, pending, code, urls["token_endpoint"], transport)
    id_token = tokens.get("id_token")
    if not isinstance(id_token, str):
        raise SsoError("identity provider sent no ID token", "missing_id_token", 401)
    alg = connection.get("id_token_alg") or "RS256"
    access_token = tokens.get("access_token") if isinstance(tokens.get("access_token"), str) \
        else None
    check = dict(issuer=connection["issuer"], audience=connection["client_id"],
                 nonce=pending["nonce"], now=now, alg=alg, leeway=leeway,
                 access_token=access_token)
    if alg == "HS256":
        claims = verify_id_token(id_token, secret=(connection.get("client_secret") or "")
                                 .encode("utf-8"), **check)
    else:
        try:
            claims = verify_id_token(id_token, jwks=cache.keys(urls["jwks_uri"], transport),
                                     **check)
        except TokenError as err:
            if err.reason != "unknown_key":
                raise
            claims = verify_id_token(
                id_token, jwks=cache.keys(urls["jwks_uri"], transport, force=True), **check)
    return Identity(claims, _username(connection, claims), _groups(connection, claims))


def _username(connection: Mapping[str, Any], claims: Mapping[str, Any]) -> str:
    wanted = connection.get("username_claim")
    for name in ([wanted] if wanted else ["email", "preferred_username", "upn"]):
        value = claims.get(name)
        if isinstance(value, str) and value and len(value) <= 254 \
                and not any(char.isspace() for char in value):
            return value
    if wanted:
        raise SsoError("ID token has no usable %s claim" % wanted, "missing_username", 401)
    return claims["sub"]


def _groups(connection: Mapping[str, Any], claims: Mapping[str, Any]) -> List[str]:
    value = claims.get(connection.get("groups_claim") or "groups")
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item][:1000]
