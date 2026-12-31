"""Sign-in, the caller's own identity, the permission catalogue and the SCIM mount.

    GET  /v1/auth/status          public: is first-run setup needed and what proof it
                                  asks for, how can one sign in
    POST /v1/auth/setup           public, only while no person can sign in: the first
                                  administrator. Asks for the admin API key when the
                                  install has one, else for a caller on the machine itself
    POST /v1/auth/login           public: password sign-in, sets the session cookie
    POST /v1/auth/logout          ends the session, clears the cookie
    GET  /v1/auth/oidc/start      public: redirect to the identity provider
    GET  /v1/auth/oidc/callback   public: finish single sign-on, set the session cookie
    GET  /v1/me                   the caller: user, roles, permissions, data scope
    GET  /v1/permissions          the permission catalogue
    *    /scim/v2/...             SCIM 2.0, with its own bearer token

Two-step sign-in. When the password is right and a second step is due, `login` answers
403 `mfa_required` (or `mfa_enrollment_required`) and sets a half-session cookie that
only these three routes read. It is not a session: nothing else accepts it.

    POST /v1/auth/mfa/verify          half-session + code: finish signing in
    POST /v1/auth/mfa/setup           half-session: the secret and `otpauth://` URI, once
    POST /v1/auth/mfa/setup/confirm   half-session + first code: turn it on, sign in,
                                      show the recovery codes once

The caller's own sign-in security. These need a session; an API key cannot use them.

    GET  /v1/auth/mfa                   is two-step sign-in on, required, codes left
    POST /v1/auth/mfa/enroll            password again: the secret and URI, once
    POST /v1/auth/mfa/enroll/confirm    first code: turn it on, show the recovery codes
    POST /v1/auth/mfa/disable           a code: turn it off (refused while required)
    POST /v1/auth/mfa/recovery-codes    a code: replace the recovery codes
    POST /v1/auth/password              change your own password; other sessions end
    POST /v1/auth/sessions/revoke-others  end every session of yours but this one

The session cookie is `HttpOnly`; the CSRF token is returned in the body (and in a
readable `trailgrep_csrf` cookie) and must come back in `X-CSRF-Token` on every write. The
routes that set a cookie before there is a session refuse a request that a browser says
another site started.
"""

import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.api import ApiError, Request, Response
from trailgrep.auth import AuthError, CsrfError, MfaRequired, Unauthenticated, catalogue
from trailgrep.auth.firstrun import SetupRefused, bearer_key
from trailgrep.auth.web import (CSRF_HEADER, clear_mfa_cookie, clear_session_cookie, cross_site,
                             csrf_ok, csrf_token, mfa_token_from_cookie,
                             second_step_response, session_cookie,
                             session_token_from_cookie)

CSRF_COOKIE = "trailgrep_csrf"
STATE_COOKIE = "trailgrep_oidc_state"
STATE_SECONDS = 600
OIDC_START = "/v1/auth/oidc/start"
OIDC_CALLBACK = "/v1/auth/oidc/callback"
SCIM_TYPE = "application/scim+json"


def register(router: Any) -> None:
    router.get("/v1/auth/status", auth_status, auth=False)
    router.post("/v1/auth/setup", setup, auth=False, csrf=False)
    router.post("/v1/auth/login", login, auth=False, csrf=False)
    router.post("/v1/auth/logout", logout, auth=False, csrf=False)
    router.post("/v1/auth/mfa/verify", mfa_verify, auth=False, csrf=False)
    router.post("/v1/auth/mfa/setup", mfa_setup, auth=False, csrf=False)
    router.post("/v1/auth/mfa/setup/confirm", mfa_setup_confirm, auth=False, csrf=False)
    router.get("/v1/auth/mfa", mfa_status)
    router.post("/v1/auth/mfa/enroll", mfa_enroll, audit="mfa.enroll_start")
    router.post("/v1/auth/mfa/enroll/confirm", mfa_enroll_confirm, audit="mfa.enroll")
    router.post("/v1/auth/mfa/disable", mfa_disable, audit="mfa.disable")
    router.post("/v1/auth/mfa/recovery-codes", mfa_recovery_codes,
                audit="mfa.recovery_codes")
    router.post("/v1/auth/password", change_password, audit="auth.password_change")
    router.post("/v1/auth/sessions/revoke-others", revoke_other_sessions,
                audit="session.revoke")
    router.get(OIDC_START, oidc_start, auth=False)
    router.get(OIDC_CALLBACK, oidc_callback, auth=False)
    router.get("/v1/me", me)
    router.get("/v1/permissions", permissions)
    for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        router.add(method, "/scim/v2/{rest:path}", scim, auth=False, csrf=False)


# --------------------------------------------------------------------------- cookies


def _secure(app: Any) -> bool:
    return bool(getattr(app.config, "secure", False))


def _csrf_cookie(token: Optional[str], max_age: int, secure: bool) -> str:
    parts = ["%s=%s" % (CSRF_COOKIE, token or ""), "Path=/", "Max-Age=%d" % max_age,
             "SameSite=Lax"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def _state_cookie(state: str, max_age: int, secure: bool) -> str:
    parts = ["%s=%s" % (STATE_COOKIE, state), "Path=/v1/auth/oidc", "Max-Age=%d" % max_age,
             "HttpOnly", "SameSite=Lax"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def _signed_in(app: Any, token: str, principal: Any,
               request: Optional[Request] = None) -> Tuple[Dict[str, Any],
                                                           List[Tuple[str, str]]]:
    """The body and cookies for a session that has just started.

    The session token is always a new one made by the server. With `request`, the session
    the browser carried until now ends, so the one it replaces cannot be used again, and
    a half-session cookie is cleared."""
    from trailgrep.server.identity import me_payload
    secure = _secure(app)
    max_age = int(app.auth.settings()["session_ttl_seconds"])
    headers = [("Set-Cookie", session_cookie(token, max_age, secure)),
               ("Set-Cookie", _csrf_cookie(csrf_token(token), max_age, secure)),
               ("Cache-Control", "no-store")]
    if request is not None:
        old = session_token_from_cookie(request.header("cookie"))
        if old and old != token:
            app.auth.logout(old, principal)
        if mfa_token_from_cookie(request.header("cookie")):
            headers.append(("Set-Cookie", clear_mfa_cookie(secure)))
    return me_payload(app, principal, session_token=token), headers


def _own_site(app: Any, request: Request) -> None:
    """Refuse a request that a browser says another site started. For the routes that set
    a cookie before there is a session, where no CSRF token can be asked for."""
    if cross_site(request.headers, app.config.get("public_url")):
        app.audit(request, "access.denied", None,
                  {"reason": "request came from another site"}, "denied")
        raise CsrfError("This request came from another site, so it was refused. Open "
                        "the sign-in page of this server and try again.")


def _second_step(app: Any, err: MfaRequired) -> Response:
    """The answer to a sign-in that needs its second step: the half-session cookie, and
    the CSRF token for that step in the body and in the readable cookie."""
    secure = _secure(app)
    payload, headers = second_step_response(err, secure)
    headers.append(("Set-Cookie", _csrf_cookie(payload["mfa"]["csrf_token"],
                                               payload["mfa"]["expires_in"], secure)))
    return Response.json(payload, err.status, headers)


def _demo(app: Any) -> Dict[str, Any]:
    """Whether this server can load demo data and whether it is loaded.

    The demo service is asked when the server has one; otherwise the demo package that
    the `/v1/demo` routes use. Anything that goes wrong reads as "not available": the
    sign-in page must load either way."""
    out = {"available": False, "present": False, "state": "absent"}
    try:
        service = (getattr(app, "services", None) or {}).get("demo")
        if service is not None and callable(getattr(service, "status", None)):
            status = service.status()
            available = getattr(service, "available", True)
            available = bool(available() if callable(available) else available)
        else:
            from trailgrep import demo
            try:
                app.router.match("POST", "/v1/demo/seed")   # is the demo mounted here
                demo.data_dir(app)                          # and has it somewhere to write
                available = True
            except Exception:  # noqa: BLE001 - not mounted, or no data directory
                available = False
            status = demo.status(app)
        if isinstance(status, Mapping):
            out["present"] = bool(status.get("present"))
            out["state"] = str(status.get("state") or "absent")
        out["available"] = available
    except Exception:  # noqa: BLE001 - the page must still load
        pass
    return out


def _caller_place(app: Any, request: Request) -> Dict[str, Any]:
    """Where a request comes from, as the first-run rules need it: the caller's address,
    the address the server binds, and whether addresses are taken from a proxy."""
    config = app.config
    return {"remote_ip": request.remote_ip, "listen": config.get("listen"),
            "trust_proxy": bool(config.get("trust_proxy")),
            "host": request.header("host"), "public_url": config.get("public_url")}


# --------------------------------------------------------------------------- handlers


def auth_status(app: Any, request: Request) -> Any:
    """What the sign-in page needs before anyone is signed in. `setup` says whether the
    first administrator is still to be created and which proof that takes: the admin API
    key of the install (`needs_bootstrap_key`), or being on the server itself
    (`local_only`)."""
    from trailgrep.server.app import VERSION
    from trailgrep.server.identity import workspace
    from trailgrep.auth import password_policy
    settings = app.auth.settings()
    connections = app.sso.connections()
    demo = _demo(app)
    first = app.auth.firstrun.status(**_caller_place(app, request))
    return {
        "setup_required": first["required"],
        "setup": first,
        "password": bool(settings["password_login"]),
        "sso": {"enabled": bool(connections),
                "provider": connections[0]["name"] if connections else None,
                "start_path": OIDC_START, "connections": connections},
        "signed_in": request.principal is not None,
        "demo_data_available": demo["available"],
        "demo_data_loaded": demo["present"],
        "mfa": {"required": bool(settings["require_mfa"]), "methods": ["totp"]},
        "password_policy": password_policy(settings),
        "workspace": {"name": workspace(app)["name"]},
        "version": VERSION,
    }


_SETUP_DONE = "Setup is already done. Sign in, or ask an administrator for an account."


def setup(app: Any, request: Request) -> Any:
    """Create the first administrator and sign them in: `{"username", "password"}`, and
    optionally `email`, `name`, `workspace`. Works only while no person can sign in
    (service accounts and accounts without a password do not count).

    An install started with an admin API key asks for it: send it as `bootstrap_key` or
    in an `Authorization: Bearer` header. Without such a key, setup is taken only from
    the machine the server runs on. The password must meet the password policy; the
    answer says what to fix."""
    _own_site(app, request)
    body = request.json_object()
    if not app.first_run:
        raise ApiError.conflict(_SETUP_DONE, "setup_done")
    sent = body.get("bootstrap_key")
    try:
        proof = app.auth.firstrun.check(
            sent if isinstance(sent, str) and sent.strip()
            else bearer_key(request.header("authorization")), **_caller_place(app, request))
    except SetupRefused as err:
        app.audit(request, "auth.setup", None, {"reason": err.reason, "code": err.code},
                  "denied")
        raise
    username = body.get("username") or body.get("email")
    password = body.get("password")
    if not isinstance(username, str) or not username.strip() or not isinstance(password, str):
        raise ApiError.bad_request("Send a username (or an email address) and a password.")
    name = body.get("name") or body.get("display_name")
    workspace_name = body.get("workspace") or body.get("workspace_name")
    if isinstance(workspace_name, Mapping):
        workspace_name = workspace_name.get("name")
    taken = app.store.get_by_unique("users", username.strip())
    if taken is not None and taken.body.get("type") == "service":
        raise ApiError.conflict(
            "The name %s belongs to a service account of this install. Choose another "
            "name, for example your email address." % username.strip(),
            "username_taken", field="username")
    hashed = app.auth.password_hash(password)   # slow: before the write lock is taken
    with app.store.transaction():
        if not app.first_run:      # someone else finished setup in the meantime
            raise ApiError.conflict(_SETUP_DONE, "setup_done")
        user = app.auth.create_user(
            username.strip(), password, roles=["admin"], hashed=hashed,
            email=body.get("email") if isinstance(body.get("email"), str) else None,
            display_name=name if isinstance(name, str) and name.strip() else None,
            actor={"id": "setup", "type": "system", "ip": request.remote_ip})
        if isinstance(workspace_name, str) and workspace_name.strip():
            app.store.set_setting("workspace", {"name": workspace_name.strip()[:100]},
                                  actor={"id": user.id, "type": "user",
                                         "name": user.body.get("username"),
                                         "ip": request.remote_ip})
    target = {"kind": "users", "id": user.id, "name": user.body.get("username")}
    try:
        token, principal = app.auth.login(username.strip(), password, request.remote_ip,
                                          request.header("user-agent"))
    except MfaRequired as err:
        # `require_mfa` came with the configuration: the account exists, and the first
        # sign-in sets the authenticator up like any other.
        request.audited = True  # type: ignore[attr-defined]
        app.store.record_audit({"id": "setup", "type": "system", "ip": request.remote_ip},
                               "auth.setup", target, "success", {"proof": proof})
        return _second_step(app, err)
    request.principal = principal
    app.audit(request, "auth.setup", target, {"proof": proof})
    payload, headers = _signed_in(app, token, principal, request)
    demo = _demo(app)
    payload["demo_data"] = {
        "loaded": demo["present"], "available": demo["available"],
        "reason": None if demo["present"] else
        "Setup does not load demo data. Load it from the app or with POST /v1/demo/seed."
        if demo["available"] else "This server cannot load demo data."}
    return Response.json(payload, 201, headers)


def login(app: Any, request: Request) -> Any:
    """Password sign-in: `{"username", "password"}`. Sets the session cookie.

    A wrong name, a wrong password, a disabled account and an account without a password
    all get the same 401, and too many failures get 429 whether or not the account
    exists. When a second step is due the answer is 403 `mfa_required` (send the code to
    `POST /v1/auth/mfa/verify`) or `mfa_enrollment_required` (start with
    `POST /v1/auth/mfa/setup`); it sets the half-session cookie and there is no session
    yet. `trailgrep.auth` records every attempt, so nothing more is audited."""
    request.audited = True  # type: ignore[attr-defined]
    _own_site(app, request)
    body = request.json(required=False)
    if isinstance(body, dict) and "username" not in body and isinstance(body.get("email"), str):
        body = dict(body, username=body["email"])
    if not isinstance(body, Mapping) or not isinstance(body.get("username"), str) \
            or not isinstance(body.get("password"), str):
        raise ApiError.bad_request("Send a JSON object with username and password.")
    try:
        token, principal = app.auth.login(body["username"], body["password"],
                                          request.remote_ip, request.header("user-agent"))
    except MfaRequired as err:
        return _second_step(app, err)
    except AuthError as err:
        response = Response.error(err)
        retry = getattr(err, "retry_after", None)
        if retry and not any(name.lower() == "retry-after" for name, _ in response.headers):
            response.headers.append(("Retry-After", str(retry)))
        return response
    payload, headers = _signed_in(app, token, principal, request)
    return Response.json(payload, 200, headers)


def logout(app: Any, request: Request) -> Any:
    """End the session and clear the cookies. With a cookie session the CSRF header is
    required, so another site cannot sign a user out. A request with no session, or one
    that has already ended, still clears the cookies and answers 200."""
    request.audited = True  # type: ignore[attr-defined]
    secure = _secure(app)
    token = None
    bearer = request.bearer()
    if request.header("authorization"):
        if bearer and bearer.startswith("pls_"):
            token = bearer
    else:
        token = session_token_from_cookie(request.header("cookie"))
        if token and not csrf_ok(request.method, token, request.header(CSRF_HEADER)):
            app.audit(request, "access.denied", None,
                      {"reason": "missing or wrong CSRF token"}, "denied")
            raise CsrfError("This request needs the %s header. Reload the page and try "
                            "again." % CSRF_HEADER)
    if token:
        app.auth.logout(token, request.principal)  # the store records who signed out
    half = mfa_token_from_cookie(request.header("cookie"))
    headers = [("Set-Cookie", clear_session_cookie(secure)),
               ("Set-Cookie", _csrf_cookie(None, 0, secure)), ("Cache-Control", "no-store")]
    if half:
        headers.append(("Set-Cookie", clear_mfa_cookie(secure)))
    return Response.json({"ok": True}, 200, headers)


def oidc_start(app: Any, request: Request) -> Any:
    """Begin single sign-on: `?connection=<id or name>` (optional when there is one)."""
    wanted = request.str_query("connection")
    if not wanted:
        known = app.sso.connections()
        if len(known) != 1:
            raise ApiError.bad_request(
                "Say which single sign-on connection to use with ?connection=<name>."
                if known else "Single sign-on is not set up on this server.",
                "sso_connection_needed" if known else "sso_not_configured")
        wanted = known[0]["id"]
    redirect_uri = app.config["public_url"].rstrip("/") + OIDC_CALLBACK
    url, state = app.sso.begin_login(wanted, redirect_uri, request.str_query("login_hint"))
    response = Response.redirect(url)
    response.headers.append(("Set-Cookie", _state_cookie(state, STATE_SECONDS, _secure(app))))
    response.headers.append(("Cache-Control", "no-store"))
    return response


def oidc_callback(app: Any, request: Request) -> Any:
    """Finish single sign-on and send the browser to the app, or back to the sign-in
    page with the reason when it failed. `trailgrep.auth` records the outcome."""
    request.audited = True  # type: ignore[attr-defined]
    secure = _secure(app)
    home = app.config["public_url"].rstrip("/") + "/"
    clear_state = ("Set-Cookie", _state_cookie("", 0, secure))
    try:
        result = app.sso.finish_login(request.query, browser_state=request.cookies.get(
            STATE_COOKIE) or "", ip=request.remote_ip, user_agent=request.header("user-agent"))
    except AuthError as err:
        target = home + "#/login?" + urllib.parse.urlencode({"error": err.message})
        response = Response.redirect(target)
        response.headers.append(clear_state)
        return response
    _, headers = _signed_in(app, result.session_token, result.principal, request)
    response = Response.redirect(home)
    response.headers.extend(headers)
    response.headers.append(clear_state)
    return response


def me(app: Any, request: Request) -> Any:
    from trailgrep.server.identity import me_payload
    return me_payload(app, request.principal, request.access,
                      getattr(request, "session_token", None))


def permissions(app: Any, request: Request) -> Any:
    """The permission catalogue and the built-in roles, for the role editor."""
    from trailgrep.server.identity import listing
    return listing(catalogue())


def scim(app: Any, request: Request) -> Any:
    """SCIM 2.0. `trailgrep.auth.scim` checks the SCIM bearer token and records changes."""
    from trailgrep.auth.scim import Scim
    request.audited = True  # type: ignore[attr-defined]

    def body() -> Any:
        # Read once the token was accepted, and not before: a caller without one gets
        # 401 whatever the body holds, and nothing of it is decoded for them.
        return request.json(required=False) if request.body.strip() else None
    status, payload = Scim(app.auth).handle_scim(
        request.method, "/" + request.params.get("rest", ""), request.query, body,
        request.header("authorization"))
    if payload is None:
        return Response.empty(status)
    response = Response.json(payload, status)
    response.content_type = SCIM_TYPE
    return response


# --------------------------------------------------------------------------- second step


def _fields(body: Mapping[str, Any], allowed: Tuple[str, ...]) -> None:
    """Refuse a body with a field these routes do not have, so a misspelt one is not
    dropped without a word."""
    for key in body:
        if key not in allowed:
            takes = "the fields are %s" % ", ".join(allowed) if allowed \
                else "this request takes no fields"
            raise ApiError.bad_request(
                "%s is not a field of this request; %s." % (key, takes),
                "unknown_field", field=str(key))


def _half_session(app: Any, request: Request) -> str:
    """The half-session of this request, once the request is known to come from the
    sign-in page of this server: not another site, and carrying the CSRF token that was
    given with the half-session."""
    request.audited = True  # type: ignore[attr-defined]
    _own_site(app, request)
    token = mfa_token_from_cookie(request.header("cookie"))
    if not token:
        raise Unauthenticated("This sign-in has expired or was already used. Start again "
                              "with your password.")
    if not csrf_ok(request.method, token, request.header(CSRF_HEADER)):
        app.audit(request, "access.denied", None,
                  {"reason": "missing or wrong CSRF token"}, "denied")
        raise CsrfError("This request needs the %s header. Reload the page and try "
                        "again." % CSRF_HEADER)
    return token


def _half_failed(app: Any, token: str, err: AuthError) -> Response:
    """The answer to a second step that failed. The cookie goes when the half-session
    is over (used up, expired, or the account is locked), so the page starts again."""
    response = Response.error(err)
    response.headers.append(("Cache-Control", "no-store"))
    try:
        app.auth.mfa.challenge(token)
    except AuthError:
        response.headers.append(("Set-Cookie", clear_mfa_cookie(_secure(app))))
    return response


def mfa_verify(app: Any, request: Request) -> Any:
    """The second step of a sign-in: `{"code": "123456"}` from the authenticator app, or
    one of the recovery codes. Needs the half-session cookie that `login` set and its
    CSRF token; answers like `login` and sets the session cookie. A code works once. A
    wrong code counts as a failed sign-in, and a few of them end the half-session."""
    token = _half_session(app, request)
    body = request.json_object()
    _fields(body, ("code",))
    try:
        session, principal = app.auth.complete_login(
            token, body.get("code"), request.remote_ip, request.header("user-agent"))
    except AuthError as err:
        return _half_failed(app, token, err)
    payload, headers = _signed_in(app, session, principal, request)
    return Response.json(payload, 200, headers)


def mfa_setup(app: Any, request: Request) -> Any:
    """Start setting up an authenticator during sign-in, when the workspace requires
    two-step sign-in and the account has none. Needs the half-session cookie. Answers
    with the secret and the `otpauth://` URI to scan; this is the only time the secret
    is shown. Asking again makes a new secret and the earlier one stops working."""
    token = _half_session(app, request)
    _fields(request.json_object(required=False), ())
    try:
        found = app.auth.begin_enrollment_login(token, request.remote_ip)
    except AuthError as err:
        return _half_failed(app, token, err)
    return Response.json(found, 200, [("Cache-Control", "no-store")])


def mfa_setup_confirm(app: Any, request: Request) -> Any:
    """Finish setting up the authenticator with its first code, `{"code": "123456"}`, and
    sign in. Answers like `login`, plus `recovery_codes`: ten codes, each good for one
    sign-in when the authenticator is not at hand. They are shown this once."""
    token = _half_session(app, request)
    body = request.json_object()
    _fields(body, ("code",))
    try:
        session, principal, codes = app.auth.complete_enrollment_login(
            token, body.get("code"), request.remote_ip, request.header("user-agent"))
    except AuthError as err:
        return _half_failed(app, token, err)
    payload, headers = _signed_in(app, session, principal, request)
    payload["recovery_codes"] = codes
    return Response.json(payload, 200, headers)


# --------------------------------------------------------------------------- the caller's own


def _no_store(value: Any, status: int = 200) -> Response:
    return Response.json(value, status, [("Cache-Control", "no-store")])


def mfa_status(app: Any, request: Request) -> Any:
    """Whether two-step sign-in is on for the caller, whether the workspace requires it,
    how many recovery codes are left, and whether this session passed it. Never the
    secret or a code."""
    principal = request.principal
    if not principal.user_id:
        return {"enabled": False, "pending": False, "method": None, "confirmed_at": None,
                "last_used_at": None, "recovery_codes_left": 0, "session_passed": False,
                "required": bool(app.auth.settings()["require_mfa"]), "exempt": True}
    out = app.auth.mfa.status(principal.user_id)
    out["session_passed"] = bool(principal.session_id) \
        and app.auth.sessions.passed_mfa(principal.session_id)
    out["exempt"] = principal.via == "sso"     # the identity provider does the second step
    return out


def mfa_enroll(app: Any, request: Request) -> Any:
    """Start setting up an authenticator: `{"password": ...}`. The password is asked for
    again so that a session left open cannot be used to attach someone else's
    authenticator. Answers with the secret and the `otpauth://` URI, once."""
    request.audited = True  # type: ignore[attr-defined]
    body = request.json_object()
    _fields(body, ("password",))
    return _no_store(app.auth.enroll_begin(request.principal, body.get("password")))


def mfa_enroll_confirm(app: Any, request: Request) -> Any:
    """Turn two-step sign-in on with the first code from the authenticator:
    `{"code": "123456"}`. This session stays; your other sessions end. Answers with the
    ten recovery codes, shown this once."""
    request.audited = True  # type: ignore[attr-defined]
    body = request.json_object()
    _fields(body, ("code",))
    codes = app.auth.enroll_confirm(request.principal, body.get("code"))
    return _no_store({"enabled": True, "recovery_codes": codes})


def mfa_disable(app: Any, request: Request) -> Any:
    """Turn your own two-step sign-in off: `{"code": ...}` from the authenticator or a
    recovery code. Refused while the workspace requires two-step sign-in."""
    request.audited = True  # type: ignore[attr-defined]
    body = request.json_object()
    _fields(body, ("code",))
    app.auth.mfa_disable(request.principal, body.get("code"))
    return _no_store({"enabled": False})


def mfa_recovery_codes(app: Any, request: Request) -> Any:
    """Replace your recovery codes: `{"code": ...}` from the authenticator. The old codes
    stop working; the ten new ones are shown this once."""
    request.audited = True  # type: ignore[attr-defined]
    body = request.json_object()
    _fields(body, ("code",))
    return _no_store({"recovery_codes": app.auth.mfa_recovery_codes(request.principal,
                                                                    body.get("code"))})


def change_password(app: Any, request: Request) -> Any:
    """Change your own password: `{"current_password", "new_password"}`. The new one must
    meet the password policy; the answer says what to fix. Every other session of yours
    ends, and this one stays."""
    request.audited = True  # type: ignore[attr-defined]
    body = request.json_object()
    _fields(body, ("current_password", "new_password"))
    if not isinstance(body.get("current_password"), str) \
            or not isinstance(body.get("new_password"), str):
        raise ApiError.bad_request("Send current_password and new_password.")
    ended = app.auth.change_password(request.principal, body["current_password"],
                                     body["new_password"])
    return _no_store({"ok": True, "sessions_ended": ended})


def revoke_other_sessions(app: Any, request: Request) -> Any:
    """End every session of yours except the one making this request (sign out
    everywhere else). Answers with how many ended."""
    request.audited = True  # type: ignore[attr-defined]
    principal = request.principal
    _fields(request.json_object(required=False), ())
    if not principal.user_id or not principal.session_id:
        raise ApiError.forbidden("Sign in to end your other sessions; an API key has no "
                                 "session of its own to keep.")
    ended = app.auth.sessions.revoke_others(principal.user_id, principal.session_id,
                                            principal)
    return {"revoked": ended}
