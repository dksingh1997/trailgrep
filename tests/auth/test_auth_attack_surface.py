"""The sign-in surface as an attacker meets it: one test for each thing that was looked at
and fixed or pinned. Everything goes through the whole server (`App.handle`)."""

import glob
import os
import re

import auth_flowlib as flow
import pytest
from auth_flowlib import ADMIN, PASSWORD, Client, cookie, error_code, error_message

import trailgrep.auth

ANN = "ann@example.com"
EVIL = "https://evil.example.com"


def sign_in_body(response):
    """What a failed sign-in tells the caller, without the request id."""
    return response.status, response.json_body()["error"]


# --- user enumeration -----------------------------------------------------------------------


def test_a_wrong_password_and_an_unknown_user_look_the_same(app, admin, member):
    flow.new_user(admin, ANN, "analyst")
    disabled = flow.new_user(admin, "old@example.com", "analyst")
    assert admin.patch("/v1/users/%s" % disabled, {"active": False}).status == 200
    known = Client(app).login(ANN, "not the password at all")
    unknown = Client(app).login("nobody@example.com", "not the password at all")
    gone = Client(app).login("old@example.com", PASSWORD)
    assert sign_in_body(known) == sign_in_body(unknown) == sign_in_body(gone)
    assert known.status == 401 and cookie(known, "trailgrep_session") is None


def test_lockout_does_not_reveal_which_accounts_exist(app, admin, member):
    flow.new_user(admin, ANN, "analyst")
    threshold = app.auth.settings()["lockout_threshold"]
    seen = {}
    for name in (ANN, "nobody@example.com"):
        answers = [Client(app).login(name, "wrong password %d" % number)
                   for number in range(threshold + 2)]
        seen[name] = [sign_in_body(answer) for answer in answers]
        assert flow.header(answers[-1], "Retry-After")
    # the same answers in the same order: 401s, then 429 for both, real or not
    assert seen[ANN] == seen["nobody@example.com"]
    assert [status for status, _ in seen[ANN]][-2:] == [429, 429]
    assert [status for status, _ in seen[ANN]][:threshold] == [401] * threshold
    # and the right password does not get through a lock either
    assert Client(app).login(ANN).status == 429


def test_there_is_no_password_reset_route_to_probe(app, admin):
    patterns = [route.pattern for route in app.router.routes()]
    assert not [pattern for pattern in patterns if "reset" in pattern and "mfa" not in pattern]
    assert not [pattern for pattern in patterns if "forgot" in pattern or "recover" in pattern
                and "recovery-codes" not in pattern]


# --- CSRF and cross-site sign-in ------------------------------------------------------------


@pytest.mark.parametrize("headers", [{"Origin": EVIL}, {"Sec-Fetch-Site": "cross-site"},
                                     {"Sec-Fetch-Site": "same-site"}, {"Origin": "null"}])
def test_another_site_cannot_sign_a_visitor_in(app, admin, member, headers):
    """Login CSRF: a page elsewhere posts its own credentials so the visitor works inside
    the attacker's account. A form can post JSON-looking text, so the origin is checked."""
    flow.new_user(admin, ANN, "analyst")
    victim = Client(app)
    refused = victim.post("/v1/auth/login", {"username": ANN, "password": PASSWORD},
                          headers=headers)
    assert refused.status == 403 and error_code(refused) == "csrf_failed"
    assert cookie(refused, "trailgrep_session") is None and not victim.cookies
    assert "access.denied" in flow.actions(app, "denied")


def test_the_app_itself_and_scripts_still_sign_in(app, admin, member):
    flow.new_user(admin, ANN, "analyst")
    own = app.config["public_url"].rstrip("/")
    for headers in ({}, {"Origin": own}, {"Origin": own, "Sec-Fetch-Site": "same-origin"},
                    {"Origin": "http://siem.example.com:8080", "Host": "siem.example.com:8080"}):
        signed_in = Client(app).post("/v1/auth/login", {"username": ANN, "password": PASSWORD},
                                     headers=headers)
        assert signed_in.status == 200, headers


def test_first_run_setup_refuses_another_site(tmp_path, clock):
    fresh = flow.make_app(tmp_path, clock=clock)
    try:
        refused = Client(fresh).post("/v1/auth/setup", {"username": ADMIN, "password": PASSWORD},
                                     headers={"Origin": EVIL})
        assert refused.status == 403 and fresh.first_run
        assert Client(fresh).setup().status == 201
    finally:
        fresh.close()


def test_every_route_that_changes_something_checks_csrf_for_cookie_sessions(app, admin, member):
    ann = member(ANN, "admin")
    own_check = {"/v1/auth/setup", "/v1/auth/login", "/v1/auth/logout", "/v1/auth/mfa/verify",
                 "/v1/auth/mfa/setup", "/v1/auth/mfa/setup/confirm"}
    for route in app.router.routes():
        if route.method in ("GET", "HEAD", "OPTIONS") or route.pattern.startswith("/scim/"):
            continue
        if route.pattern in own_check:
            continue                                 # these check for themselves, below
        assert route.csrf and route.auth, (route.method, route.pattern)
        path = re.sub(r"\{[^}]+\}", "x", route.pattern)
        refused = ann.send(route.method, path, {}, csrf=False)
        assert refused.status == 403 and error_code(refused) == "csrf_failed", route.pattern
    # sign-out with a session cookie needs the token too
    assert ann.post("/v1/auth/logout", csrf=False).status == 403
    assert ann.get("/v1/me").status == 200
    # SCIM never reads cookies at all
    assert ann.post("/scim/v2/Users", {"userName": "x@example.com"}).status == 401


# --- session fixation and cookies -----------------------------------------------------------


def test_a_session_token_planted_before_sign_in_is_never_adopted(app, admin, member):
    flow.new_user(admin, ANN, "analyst")
    planted = "pls_" + "A" * 43
    victim = Client(app)
    victim.cookies["trailgrep_session"] = planted
    signed_in = victim.login(ANN)
    assert signed_in.status == 200
    issued = cookie(signed_in, "trailgrep_session").split(";")[0].split("=", 1)[1]
    assert issued != planted and issued.startswith("pls_") and len(issued) == 47
    attacker = Client(app)
    attacker.cookies["trailgrep_session"] = planted
    assert attacker.get("/v1/me").status == 401


def test_signing_in_again_ends_the_session_the_browser_had(app, admin, member):
    ann = member(ANN, "analyst")
    old = ann.cookies["trailgrep_session"]
    assert ann.login(ANN).status == 200
    assert ann.cookies["trailgrep_session"] != old
    stale = Client(app)
    stale.cookies["trailgrep_session"] = old
    assert stale.get("/v1/me").status == 401
    assert ann.get("/v1/me").status == 200


def test_cookie_flags(tmp_path, clock):
    secure = flow.make_app(tmp_path, clock=clock,
                           config={"public_url": "https://siem.example.com"})
    try:
        admin = Client(secure)
        first = admin.setup()
        session, csrf = cookie(first, "trailgrep_session"), cookie(first, "trailgrep_csrf")
        for flag in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/"):
            assert flag in session.split("; "), flag
        # the CSRF token is meant to be read by the page; it is useless without the session
        assert "HttpOnly" not in csrf and "Secure" in csrf and "SameSite=Lax" in csrf
        flow.enroll(secure, admin)
        _, half = flow.half_sign_in(secure, ADMIN)
        mfa = cookie(half, "trailgrep_mfa").split("; ")
        for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/v1/auth/mfa"):
            assert flag in mfa, flag
        assert flow.header(half, "Cache-Control") == "no-store"
        assert flow.header(first, "Cache-Control") == "no-store"
        out = admin.post("/v1/auth/logout")
        assert "Max-Age=0" in cookie(out, "trailgrep_session")
    finally:
        secure.close()


# --- redirects ------------------------------------------------------------------------------


@pytest.mark.parametrize("extra", ["next=%s" % EVIL, "return_to=%s" % EVIL,
                                   "redirect_uri=%s/cb" % EVIL, "redirect=//evil.example.com",
                                   "state=x&code=y&RelayState=%s" % EVIL])
def test_single_sign_on_never_redirects_where_the_request_says(app, admin, extra):
    home = app.config["public_url"].rstrip("/") + "/"
    back = Client(app).get("/v1/auth/oidc/callback?state=abc&code=def&" + extra)
    assert back.status == 302
    target = flow.header(back, "Location")
    assert target.startswith(home + "#/login?") and "evil.example.com" not in target
    assert cookie(back, "trailgrep_session") is None
    start = Client(app).get("/v1/auth/oidc/start?" + extra)
    assert start.status == 400 and flow.header(start, "Location") is None   # no connection


def test_a_callback_without_the_browsers_state_cookie_starts_no_session(app, admin):
    back = Client(app).get("/v1/auth/oidc/callback?state=%s&code=anything" % ("s" * 43))
    assert back.status == 302 and cookie(back, "trailgrep_session") is None
    assert "error=" in flow.header(back, "Location")
    assert "Max-Age=0" in cookie(back, "trailgrep_oidc_state")


# --- tokens stay in their lane ---------------------------------------------------------------


def test_a_scim_token_only_works_on_scim_and_nothing_else_works_there(app, admin, member):
    made = admin.post("/v1/scim-tokens", {"name": "idp"})
    assert made.status == 201, made.data()
    scim = made.json_body()["token"]
    assert scim.startswith("pscim_")
    assert Client(app, key=scim).get("/scim/v2/Users").status == 200
    for path in ("/v1/me", "/v1/users", "/v1/settings", "/v1/api-keys"):
        assert Client(app, key=scim).get(path).status == 401, path
    planted = Client(app)
    planted.cookies["trailgrep_session"] = scim
    assert planted.get("/v1/me").status == 401
    # an administrator's API key and session are not SCIM credentials
    key = admin.post("/v1/api-keys", {"name": "k"}).json_body()["key"]
    assert Client(app, key=key).get("/scim/v2/Users").status == 401
    assert Client(app, key=admin.cookies["trailgrep_session"]).get("/scim/v2/Users").status == 401
    assert admin.get("/scim/v2/Users").status == 401


# --- disabling an account -------------------------------------------------------------------


def test_disabling_an_account_stops_its_sessions_keys_and_half_sessions_at_once(app, admin, member):
    ann = member(ANN, "analyst")
    key = ann.post("/v1/api-keys", {"name": "ci", "roles": ["analyst"]}).json_body()["key"]
    secret, _ = flow.enroll(app, ann)
    waiting, half = flow.half_sign_in(app, ANN)
    assert half.status == 403
    assert ann.get("/v1/me").status == 200 and Client(app, key=key).get("/v1/me").status == 200

    assert admin.patch("/v1/users/%s" % ann.user_id, {"active": False}).status == 200
    assert ann.get("/v1/me").status == 401
    assert Client(app, key=key).get("/v1/me").status == 401
    late = waiting.post("/v1/auth/mfa/verify", {"code": flow.code(app, secret)})
    assert late.status == 401 and cookie(late, "trailgrep_session") is None
    assert Client(app).login(ANN).status == 401
    # turning the account back on does not bring the old session or key back
    assert admin.patch("/v1/users/%s" % ann.user_id, {"active": True}).status == 200
    assert ann.get("/v1/me").status == 401 and Client(app, key=key).get("/v1/me").status == 401


# --- comparisons ----------------------------------------------------------------------------


def test_secrets_are_compared_in_constant_time():
    folder = os.path.dirname(trailgrep.auth.__file__)
    holders = ("sessions", "apikeys", "scim", "mfa", "totp", "web", "oidc", "sso", "passwords",
               "jwt")
    secret_names = re.compile(r"(token_hash|signature|digest|csrf|recovery|secret|nonce|"
                              r"browser_state|expected_mac|\bmac\b)")
    for name in holders:
        with open(os.path.join(folder, name + ".py"), encoding="utf-8") as handle:
            source = handle.read()
        assert "compare_digest" in source, name
        for number, line in enumerate(source.splitlines(), 1):
            code_part = line.split("#", 1)[0]
            if "compare_digest" in code_part or not re.search(r"[!=]=", code_part):
                continue
            left_right = re.split(r"[!=]=", code_part)
            compared = " ".join(part.strip() for part in left_right)
            if not secret_names.search(compared):
                continue
            # lengths, kinds, settings and "is it there" are not secrets
            harmless = re.search(r"len\(|\.get\(\"token_auth_method\"\)|is None|None\b|"
                                 r"\"[a-z_]+\"|'[a-z_]+'|\bsize\b|\[:7\]", code_part)
            assert harmless, "%s.py:%d compares a secret with ==: %s" % (name, number,
                                                                        line.strip())
    assert len(glob.glob(os.path.join(folder, "*.py"))) >= len(holders)
