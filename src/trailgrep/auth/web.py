"""Web session plumbing as pure functions: cookies, the CSRF check, and the bodies of
`POST /v1/auth/login`, `POST /v1/auth/logout` and `GET /v1/me`.

The session travels in a cookie that scripts cannot read:

    Set-Cookie: trailgrep_session=pls_...; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax; Secure

Because a browser attaches that cookie by itself, every cookie-authenticated request
that changes something must also carry a CSRF token in the `X-CSRF-Token` header. The
token is an HMAC of the session token, so it needs no storage, cannot be guessed without
the session token, and stops working when the session ends. The web app receives it in
the login response and from `GET /v1/me`. Requests authenticated with an API key need no
CSRF token: a browser never attaches an `Authorization` header on its own.

A password sign-in that needs a second step does not start a session. It starts a
half-session, which travels in its own cookie:

    Set-Cookie: trailgrep_mfa=plm_...; Path=/v1/auth/mfa; Max-Age=300; HttpOnly; SameSite=Strict; Secure

The browser sends that cookie only to the second-step routes and never on a request that
another site started. Nothing else accepts it, so it can do nothing but submit the code.
Those routes ask for the same `X-CSRF-Token` header, derived from the half-session.

The routes that set a cookie without one (sign-in, first-run setup) cannot ask for a CSRF
token, so they refuse a request that a browser says another site started
(`cross_site`): otherwise a page elsewhere could sign a visitor in to an account of its
own choosing.
"""

import hashlib
import hmac
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .errors import AuthError, CsrfError, MfaRequired, Unauthenticated
from .rbac import Principal

SESSION_COOKIE = "trailgrep_session"
MFA_COOKIE = "trailgrep_mfa"
MFA_PATH = "/v1/auth/mfa"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
_CSRF_CONTEXT = b"trailgrep/csrf/v1"


def session_cookie(token: str, max_age: int, secure: bool = True) -> str:
    """The `Set-Cookie` value that stores a session token.

    secure=False is only for plain-HTTP development on localhost; a browser will not
    send a `Secure` cookie over HTTP.
    """
    if not token or any(char in token for char in ";, \t\r\n\""):
        raise ValueError("session token is not safe to put in a cookie")
    parts = ["%s=%s" % (SESSION_COOKIE, token), "Path=/", "Max-Age=%d" % int(max_age),
             "HttpOnly", "SameSite=Lax"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def clear_session_cookie(secure: bool = True) -> str:
    """The `Set-Cookie` value that removes the session cookie."""
    parts = ["%s=" % SESSION_COOKIE, "Path=/", "Max-Age=0", "HttpOnly", "SameSite=Lax"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def mfa_cookie(token: str, max_age: int, secure: bool = True) -> str:
    """The `Set-Cookie` value that stores a half-session (password accepted, second step
    still to come). `SameSite=Strict` and the narrow path keep it away from every other
    route and from requests another site starts."""
    if not token or any(char in token for char in ";, \t\r\n\""):
        raise ValueError("half-session token is not safe to put in a cookie")
    parts = ["%s=%s" % (MFA_COOKIE, token), "Path=%s" % MFA_PATH, "Max-Age=%d" % int(max_age),
             "HttpOnly", "SameSite=Strict"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def clear_mfa_cookie(secure: bool = True) -> str:
    """The `Set-Cookie` value that removes the half-session cookie."""
    parts = ["%s=" % MFA_COOKIE, "Path=%s" % MFA_PATH, "Max-Age=0", "HttpOnly",
             "SameSite=Strict"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def parse_cookies(header: Optional[str]) -> Dict[str, str]:
    """Names and values from a `Cookie` request header. The first value of a name wins."""
    cookies = {}  # type: Dict[str, str]
    for part in (header or "").split(";"):
        name, sep, value = part.strip().partition("=")
        name = name.strip()
        if sep and name and name not in cookies:
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            cookies[name] = value
    return cookies


def session_token_from_cookie(header: Optional[str]) -> Optional[str]:
    return parse_cookies(header).get(SESSION_COOKIE) or None


def mfa_token_from_cookie(header: Optional[str]) -> Optional[str]:
    return parse_cookies(header).get(MFA_COOKIE) or None


def _origin(url: Any) -> Optional[str]:
    """`scheme://host[:port]` of a URL, lower case, without a default port."""
    if not isinstance(url, str) or "://" not in url:
        return None
    scheme, _, rest = url.strip().partition("://")
    host = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].lower()
    scheme = scheme.lower()
    if not host or "@" in host or scheme not in ("http", "https"):
        return None
    default = ":443" if scheme == "https" else ":80"
    if host.endswith(default):
        host = host[:-len(default)]
    return "%s://%s" % (scheme, host)


def cross_site(headers: Mapping[str, str], public_url: Optional[str] = None) -> bool:
    """True when a browser says this request was started by another site.

    A browser sends `Origin` on every cross-origin POST (a form included) and
    `Sec-Fetch-Site` on every request. The request is the app's own when the origin is
    the server's public URL or the host the request was sent to. A client that sends
    neither header (a script, the command line) is not a browser carrying someone's
    cookies, and passes.
    """
    fetch_site = (_header(headers, "Sec-Fetch-Site") or "").strip().lower()
    if fetch_site in ("cross-site", "same-site"):
        return True                         # a sibling domain is still another site
    origin = _header(headers, "Origin")
    if origin is None or not origin.strip():
        return False
    sent = _origin(origin)
    if sent is None:                        # "null" (a sandboxed page) or not a URL
        return True
    allowed = set()
    ours = _origin(public_url)
    if ours:
        allowed.add(ours)
    host = (_header(headers, "Host") or "").strip().lower()
    if host and "/" not in host and "@" not in host:
        for scheme in ("http", "https"):
            found = _origin("%s://%s" % (scheme, host))
            if found:
                allowed.add(found)
    return sent not in allowed


def csrf_token(session_token: str) -> str:
    """The CSRF token that belongs to a session token."""
    return hmac.new(session_token.encode("utf-8"), _CSRF_CONTEXT, hashlib.sha256).hexdigest()


def csrf_ok(method: str, session_token: Optional[str], header_value: Optional[str]) -> bool:
    """True when a cookie-authenticated request passes the CSRF check.

    Safe methods (GET, HEAD, OPTIONS) pass without a token: they must not change
    anything. Every other method needs the header to equal the session's token.
    """
    if str(method).upper() in SAFE_METHODS:
        return True
    if not session_token or not isinstance(header_value, str) or not header_value:
        return False
    return hmac.compare_digest(csrf_token(session_token).encode("ascii"),
                               header_value.strip().encode("utf-8"))


def _header(headers: Mapping[str, str], name: str) -> Optional[str]:
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return value
    return None


def authenticate_request(auth: Any, method: str, headers: Mapping[str, str],
                         ip: Optional[str] = None) -> Principal:
    """Authenticate one HTTP request and enforce CSRF for cookie sessions.

    An `Authorization` header is used when present (no CSRF check). Otherwise the
    session cookie is used, and a write without a valid `X-CSRF-Token` header raises
    CsrfError before anything else happens.
    """
    authorization = _header(headers, "Authorization")
    if authorization:
        return auth.authenticate(authorization=authorization, ip=ip)
    token = session_token_from_cookie(_header(headers, "Cookie"))
    if not token:
        raise Unauthenticated("no credentials were sent")
    principal = auth.authenticate(session_token=token, ip=ip)
    if not csrf_ok(method, token, _header(headers, CSRF_HEADER)):
        auth.store.record_audit(principal, "access.denied", outcome="denied",
                                detail={"reason": "missing or wrong CSRF token",
                                        "method": str(method).upper()})
        raise CsrfError("this request needs the %s header" % CSRF_HEADER)
    return principal


def login_response(auth: Any, body: Any, ip: Optional[str] = None,
                   user_agent: Optional[str] = None,
                   secure: bool = True) -> Tuple[int, Dict[str, Any], List[Tuple[str, str]]]:
    """`POST /v1/auth/login`. body: {"username": ..., "password": ...}.

    Returns (status, JSON body, extra response headers). On success the headers set the
    session cookie and the body carries the CSRF token and the same content as
    `GET /v1/me`. Failures return the API error body with 400, 401 or 429.

    When a second step is needed the answer is 403 with the code `mfa_required` or
    `mfa_enrollment_required`: the headers set the half-session cookie and the body's
    `mfa` object says what to do next and carries the CSRF token for that step. There is
    no session yet.
    """
    if not isinstance(body, Mapping) or not isinstance(body.get("username"), str) \
            or not isinstance(body.get("password"), str):
        return 400, {"error": {"code": "invalid_request",
                               "message": "send a JSON object with username and password"}}, []
    try:
        token, principal = auth.login(body["username"], body["password"], ip, user_agent)
    except MfaRequired as err:
        payload, headers = second_step_response(err, secure)
        return err.status, payload, headers
    except AuthError as err:
        headers = []
        retry = getattr(err, "retry_after", None)
        if retry:
            headers.append(("Retry-After", str(retry)))
        return err.status, err.to_dict(), headers
    max_age = auth.settings()["session_ttl_seconds"]
    payload = session_payload(auth, principal, token)
    headers = [("Set-Cookie", session_cookie(token, max_age, secure)),
               ("Cache-Control", "no-store")]
    return 200, payload, headers


def second_step_response(err: MfaRequired,
                         secure: bool = True) -> Tuple[Dict[str, Any], List[Tuple[str, str]]]:
    """(body, headers) that answer a sign-in which needs its second step.

    The half-session goes into its cookie and nowhere else: not into the body, not into
    a log. The body's `mfa.csrf_token` is what the second-step request sends back in
    `X-CSRF-Token`.
    """
    seconds = int(err.expires_in or 300)
    payload = err.to_dict()
    enroll = err.purpose != "verify"
    payload["mfa"] = {
        "required": True,
        "step": "enroll" if enroll else "verify",
        "methods": ["totp"] if enroll else ["totp", "recovery_code"],
        "expires_in": seconds,
        "csrf_token": csrf_token(err.token),
        "next": {"method": "POST",
                 "path": MFA_PATH + ("/setup" if enroll else "/verify")},
    }
    headers = [("Set-Cookie", mfa_cookie(err.token, seconds, secure)),
               ("Cache-Control", "no-store")]
    return payload, headers


def session_payload(auth: Any, principal: Principal,
                    session_token: Optional[str] = None) -> Dict[str, Any]:
    """`GET /v1/me`, plus the CSRF token when the caller uses a cookie session."""
    payload = auth.access.me(principal)
    if session_token:
        payload["csrf_token"] = csrf_token(session_token)
    return payload


def logout_response(auth: Any, method: str, headers: Mapping[str, str],
                    secure: bool = True) -> Tuple[int, Dict[str, Any], List[Tuple[str, str]]]:
    """`POST /v1/auth/logout`. Ends the session and clears the cookie.

    The CSRF header is required, so another site cannot sign a user out. A request with
    no session, or an already ended one, still clears the cookie and returns 200.
    """
    clear = [("Set-Cookie", clear_session_cookie(secure)), ("Cache-Control", "no-store")]
    authorization = _header(headers, "Authorization")
    if authorization:
        scheme, _, value = authorization.strip().partition(" ")
        if scheme.lower() == "bearer" and value.strip().startswith("pls_"):
            auth.logout(value.strip())
        return 200, {"ok": True}, clear
    token = session_token_from_cookie(_header(headers, "Cookie"))
    if token:
        if not csrf_ok(method, token, _header(headers, CSRF_HEADER)):
            error = CsrfError("this request needs the %s header" % CSRF_HEADER)
            return error.status, error.to_dict(), []
        auth.logout(token)
    return 200, {"ok": True}, clear
