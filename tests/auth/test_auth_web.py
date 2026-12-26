"""Web sessions: the session cookie, the CSRF check, and the login, logout and /v1/me bodies.

Everything is called as a function. No browser and no HTTP server are involved.
"""

import hashlib
import hmac

import pytest
from auth_testlib import PASSWORD

from trailgrep.auth import Forbidden, Unauthenticated, web
from trailgrep.auth.errors import CsrfError


@pytest.fixture
def alice(auth):
    return auth.create_user("alice@example.com", PASSWORD, roles=["analyst"],
                            email="alice@example.com", display_name="Alice")


def login(auth, **options):
    status, body, headers = web.login_response(
        auth, {"username": "alice@example.com", "password": PASSWORD}, **options)
    assert status == 200
    cookie = dict(headers)["Set-Cookie"]
    token = cookie.split(";")[0].split("=", 1)[1]
    return token, body, cookie


def cookie_headers(token, csrf=None, **extra):
    headers = {"Cookie": "theme=dark; %s=%s; other=1" % (web.SESSION_COOKIE, token)}
    if csrf is not None:
        headers["X-CSRF-Token"] = csrf
    headers.update(extra)
    return headers


# --- the cookie -------------------------------------------------------------------------------

def test_session_cookie_flags():
    value = web.session_cookie("pls_abc", 43200)
    assert value == "trailgrep_session=pls_abc; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax; Secure"
    plain = web.session_cookie("pls_abc", 60.9, secure=False)
    assert "Secure" not in plain and "HttpOnly" in plain and "Max-Age=60" in plain
    assert "Domain" not in value                                # host-only: no subdomain gets it
    cleared = web.clear_session_cookie()
    assert cleared == "trailgrep_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure"


@pytest.mark.parametrize("token", ["", "a;b", "a b", "a\r\nSet-Cookie: x=y", 'a"b', "a,b"])
def test_cookie_refuses_values_that_could_inject_attributes_or_headers(token):
    with pytest.raises(ValueError):
        web.session_cookie(token, 60)


def test_cookie_parsing():
    assert web.parse_cookies("a=1; trailgrep_session=pls_x; b=2") == {
        "a": "1", "trailgrep_session": "pls_x", "b": "2"}
    assert web.parse_cookies('a="quoted"; b=has=equals;c; =x;  d = 4 ') == {
        "a": "quoted", "b": "has=equals", "d": "4"}
    assert web.parse_cookies(None) == {} and web.parse_cookies("") == {}
    # The first value wins, so a cookie planted later in the header cannot replace it.
    assert web.session_token_from_cookie("trailgrep_session=first; trailgrep_session=second") == "first"
    assert web.session_token_from_cookie("trailgrep_session=") is None
    assert web.session_token_from_cookie("xtrailgrep_session=pls_x") is None


# --- CSRF -----------------------------------------------------------------------------------------

def test_csrf_token_is_an_hmac_of_the_session_token():
    token = web.csrf_token("pls_session-token")
    assert token == hmac.new(b"pls_session-token", b"trailgrep/csrf/v1", hashlib.sha256).hexdigest()
    assert len(token) == 64 and token != web.csrf_token("pls_another-session")
    assert "pls_session-token" not in token


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "post", "CONNECT", "PROPFIND"])
def test_csrf_check_for_writes(method):
    good = web.csrf_token("pls_s")
    assert web.csrf_ok(method, "pls_s", good)
    assert web.csrf_ok(method, "pls_s", " " + good + " ")
    for bad in (None, "", "x", good[:-1], good + "0", good.upper(), web.csrf_token("pls_other"),
                "pls_s", 5, [good]):
        assert not web.csrf_ok(method, "pls_s", bad), bad
    assert not web.csrf_ok(method, None, good) and not web.csrf_ok(method, "", good)


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "get"])
def test_safe_methods_need_no_csrf_token(method):
    assert web.csrf_ok(method, "pls_s", None) and web.csrf_ok(method, None, None)


# --- login ----------------------------------------------------------------------------------------

def test_login_sets_the_cookie_and_returns_me_with_a_csrf_token(auth, alice, store):
    status, body, headers = web.login_response(
        auth, {"username": "alice@example.com", "password": PASSWORD},
        ip="198.51.100.7", user_agent="tests")
    assert status == 200
    named = dict(headers)
    assert named["Cache-Control"] == "no-store"
    cookie = named["Set-Cookie"]
    assert cookie.startswith("trailgrep_session=pls_")
    assert cookie.endswith("; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax; Secure")
    token = cookie.split(";")[0].split("=", 1)[1]
    assert body["csrf_token"] == web.csrf_token(token)
    assert body["user"]["username"] == "alice@example.com" and body["user"]["id"] == alice.id
    assert body["roles"] == ["analyst"] and "alerts:write" in body["permissions"]
    assert body["data_scope"]["indexes"] == ["*", "_detections"]
    assert token not in str(body)                               # the token is only in the cookie
    session = store.list("sessions").items[0]
    assert session.body["ip"] == "198.51.100.7" and session.body["user_agent"] == "tests"


def test_login_over_plain_http_for_local_development(auth, alice):
    _, _, cookie = login(auth, secure=False)
    assert "Secure" not in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie


@pytest.mark.parametrize("body", [
    None, [], "alice", {}, {"username": "alice@example.com"}, {"password": PASSWORD},
    {"username": 5, "password": PASSWORD}, {"username": "alice@example.com", "password": None},
    {"username": ["alice@example.com"], "password": PASSWORD},
])
def test_login_with_a_malformed_body_is_a_400(auth, alice, body):
    status, payload, headers = web.login_response(auth, body)
    assert status == 400 and payload["error"]["code"] == "invalid_request" and headers == []


def test_login_failures_do_not_say_what_was_wrong_and_set_no_cookie(auth, alice):
    answers = []
    for username, password in (("alice@example.com", "wrong password here"),
                               ("nobody@example.com", PASSWORD), ("", ""),
                               ("alice@example.com", "")):
        status, payload, headers = web.login_response(auth, {"username": username,
                                                             "password": password})
        assert status == 401 and headers == []
        answers.append(payload)
    assert all(answer == answers[0] for answer in answers)
    assert answers[0]["error"]["code"] == "unauthenticated"


def test_lockout_returns_429_with_retry_after(auth, alice, clock):
    for _ in range(5):
        assert web.login_response(auth, {"username": "alice@example.com",
                                         "password": "wrong password here"})[0] == 401
    status, payload, headers = web.login_response(
        auth, {"username": "alice@example.com", "password": PASSWORD})
    assert status == 429 and payload["error"]["code"] == "account_locked"
    retry = payload["error"]["retry_after"]
    assert retry in (900, 901) and dict(headers) == {"Retry-After": str(retry)}
    clock.advance(retry + 1)
    assert web.login_response(auth, {"username": "alice@example.com",
                                     "password": PASSWORD})[0] == 200


# --- authenticating requests ------------------------------------------------------------------

def test_cookie_session_reads_without_csrf_and_writes_only_with_it(auth, alice, store):
    token, body, _ = login(auth)
    principal = web.authenticate_request(auth, "GET", cookie_headers(token), ip="198.51.100.7")
    assert principal.user_id == alice.id and principal.kind == "user"
    good = web.authenticate_request(auth, "POST", cookie_headers(token, body["csrf_token"]))
    assert good.user_id == alice.id
    lower = {"cookie": "trailgrep_session=" + token, "x-csrf-token": body["csrf_token"]}
    assert web.authenticate_request(auth, "DELETE", lower).user_id == alice.id

    store.ack_audit([event["id"] for event in store.drain_audit()])
    for headers in (cookie_headers(token), cookie_headers(token, "wrong"),
                    cookie_headers(token, web.csrf_token("pls_" + "a" * 43)),
                    cookie_headers(token, token)):
        with pytest.raises(CsrfError) as caught:
            web.authenticate_request(auth, "POST", headers)
        assert caught.value.status == 403 and caught.value.code == "csrf_failed"
        assert isinstance(caught.value, Forbidden)
    events = store.drain_audit()
    assert [event["action"] for event in events] == ["access.denied"] * 4
    assert events[0]["actor"]["id"] == alice.id and events[0]["detail"]["method"] == "POST"


def test_csrf_token_of_another_session_does_not_work(auth, alice):
    first, first_body, _ = login(auth)
    second, second_body, _ = login(auth)
    assert first_body["csrf_token"] != second_body["csrf_token"]
    with pytest.raises(CsrfError):
        web.authenticate_request(auth, "POST", cookie_headers(first, second_body["csrf_token"]))


def test_api_key_requests_need_no_csrf_token_and_win_over_a_cookie(auth, alice):
    key, record = auth.keys.create(alice.id, "ci")
    principal = web.authenticate_request(auth, "POST", {"Authorization": "Bearer " + key})
    assert principal.kind == "api_key" and principal.key_id == record.id
    token, _, _ = login(auth)
    both = cookie_headers(token, Authorization="Bearer " + key)
    assert web.authenticate_request(auth, "POST", both).kind == "api_key"
    # A bad Authorization header fails; it does not fall back to the cookie.
    with pytest.raises(Unauthenticated):
        web.authenticate_request(auth, "GET", cookie_headers(token, Authorization="Bearer nope"))
    with pytest.raises(Unauthenticated):
        web.authenticate_request(auth, "GET", cookie_headers(token, Authorization="Basic abc"))


def test_requests_without_or_with_dead_credentials_are_unauthenticated(auth, alice, clock):
    for headers in ({}, {"Cookie": "theme=dark"}, {"Cookie": "trailgrep_session="},
                    {"Cookie": "trailgrep_session=pls_" + "a" * 43},
                    {"Cookie": "trailgrep_session=garbage"}):
        with pytest.raises(Unauthenticated):
            web.authenticate_request(auth, "GET", headers)
    token, body, _ = login(auth)
    clock.advance(3601)                                          # idle for more than an hour
    with pytest.raises(Unauthenticated):
        web.authenticate_request(auth, "GET", cookie_headers(token))
    with pytest.raises(Unauthenticated):                         # not a CSRF error: no session
        web.authenticate_request(auth, "POST", cookie_headers(token, body["csrf_token"]))


# --- /v1/me -----------------------------------------------------------------------------------------

def test_session_payload_for_cookie_sessions_and_api_keys(auth, alice):
    token, _, _ = login(auth)
    principal = web.authenticate_request(auth, "GET", cookie_headers(token))
    payload = web.session_payload(auth, principal, token)
    assert payload["csrf_token"] == web.csrf_token(token)
    assert payload["user"]["display_name"] == "Alice" and payload["auth"]["kind"] == "user"
    key, record = auth.keys.create(alice.id, "ci", roles=[])
    key_principal = web.authenticate_request(auth, "GET", {"Authorization": "Bearer " + key})
    key_payload = web.session_payload(auth, key_principal)
    assert "csrf_token" not in key_payload
    assert key_payload["auth"]["kind"] == "api_key" and key_payload["auth"]["key_id"] == record.id
    assert key_payload["roles"] == [] and key_payload["permissions"] == []
    assert key_payload["data_scope"]["indexes"] == []
    auth.disable_user(alice.id)
    with pytest.raises(Forbidden):
        web.session_payload(auth, principal, token)


# --- logout -------------------------------------------------------------------------------------

def test_logout_ends_the_session_and_clears_the_cookie(auth, alice, store):
    token, body, _ = login(auth)
    status, payload, headers = web.logout_response(
        auth, "POST", cookie_headers(token, body["csrf_token"]))
    assert status == 200 and payload == {"ok": True}
    assert dict(headers)["Set-Cookie"] == web.clear_session_cookie()
    assert store.count("sessions") == 0
    with pytest.raises(Unauthenticated):
        web.authenticate_request(auth, "GET", cookie_headers(token))
    # Signing out twice, or with no session at all, still answers 200 and clears the cookie.
    for headers_in in (cookie_headers(token, body["csrf_token"]), {}, {"Cookie": "a=b"}):
        status, payload, headers = web.logout_response(auth, "POST", headers_in)
        assert status == 200 and dict(headers)["Set-Cookie"].startswith("trailgrep_session=;")


def test_logout_needs_the_csrf_header_so_another_site_cannot_sign_you_out(auth, alice, store):
    token, body, _ = login(auth)
    for headers in (cookie_headers(token), cookie_headers(token, "wrong")):
        status, payload, out = web.logout_response(auth, "POST", headers)
        assert status == 403 and payload["error"]["code"] == "csrf_failed" and out == []
    assert store.count("sessions") == 1
    assert web.authenticate_request(auth, "GET", cookie_headers(token)).user_id == alice.id


def test_logout_with_a_bearer_session_token_and_with_an_api_key(auth, alice, store):
    token, _, _ = login(auth)
    key, _ = auth.keys.create(alice.id, "ci")
    status, _, _ = web.logout_response(auth, "POST", {"Authorization": "Bearer " + key})
    assert status == 200 and store.count("api_keys") == 1 and store.count("sessions") == 1
    status, _, headers = web.logout_response(auth, "POST", {"Authorization": "Bearer " + token},
                                             secure=False)
    assert status == 200 and store.count("sessions") == 0
    assert "Secure" not in dict(headers)["Set-Cookie"]
