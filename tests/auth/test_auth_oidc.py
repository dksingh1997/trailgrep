"""OpenID Connect sign-in against an in-memory fake provider.

No identity provider is contacted. `FakeIdp` (auth_testlib.py) plays the provider: it
serves a discovery document and a key set, and signs ID tokens with a test key.
"""

import base64
import json
import urllib.parse

import auth_testkeys as keys
import pytest
from auth_testkey_data import KEY_D, KEY_E, KEY_N, OTHER_D, OTHER_E, OTHER_N
from auth_testlib import (CLIENT_ID, CLIENT_SECRET, ISSUER, NOW, PASSWORD, REDIRECT, FakeIdp,
                          claims)

from trailgrep.auth import Unauthenticated, oidc
from trailgrep.auth.errors import SsoError, TokenError
from trailgrep.auth.sso import SingleSignOn
from trailgrep.store import ValidationError


def connection_body(**changes):
    body = {"name": "okta", "issuer": ISSUER, "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET, "default_roles": ["reader"],
            "group_role_map": {"secops": ["analyst"], "detection": ["detection_engineer"],
                               "ghosts": ["no-such-role"]}}
    body.update(changes)
    return {key: value for key, value in body.items() if value is not None}


@pytest.fixture
def idp(clock):
    return FakeIdp(clock)


@pytest.fixture
def connection(store):
    return store.create("sso_connections", connection_body())


@pytest.fixture
def sso(auth, idp, connection):
    return SingleSignOn(auth, idp)


def sign_in(sso, idp, name="okta", code="good-code", **finish):
    """Run a whole sign-in: start, let the fake browser visit the provider, come back."""
    url, state = sso.begin_login(name, REDIRECT)
    idp.authorize(url)
    return sso.finish_login({"state": state, "code": code}, **finish)


def failure(sso, idp, reason, kind=SsoError, **finish):
    with pytest.raises(kind) as caught:
        sign_in(sso, idp, **finish)
    assert caught.value.reason == reason, caught.value.message
    return caught.value


# --- begin_login ------------------------------------------------------------------------------

def test_begin_login_builds_the_authorization_url(sso, idp, store):
    url, state = sso.begin_login("okta", REDIRECT)
    assert url.startswith(ISSUER + "/authorize?")
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    assert query["response_type"] == "code" and query["client_id"] == CLIENT_ID
    assert query["redirect_uri"] == REDIRECT and query["scope"] == "openid email profile"
    assert query["state"] == state and len(state) >= 43 and len(query["nonce"]) >= 43
    assert query["code_challenge_method"] == "S256"
    assert CLIENT_SECRET not in url
    pending = store.get_by_unique("sso_logins", state, private=True)
    assert pending.body["nonce"] == query["nonce"]
    assert oidc.pkce_challenge(pending.body["code_verifier"]) == query["code_challenge"]
    assert pending.body["expires_at"] == NOW + 600
    # The verifier and the nonce never leave through a normal read.
    public = store.get_by_unique("sso_logins", state)
    assert "code_verifier" not in public.body and "nonce" not in public.body


def test_each_login_gets_fresh_state_nonce_and_verifier(sso):
    first = dict(urllib.parse.parse_qsl(sso.begin_login("okta", REDIRECT)[0]))
    second = dict(urllib.parse.parse_qsl(sso.begin_login("okta", REDIRECT)[0]))
    for name in ("state", "nonce", "code_challenge"):
        assert first[name] != second[name]


def test_begin_login_options_and_refusals(sso, idp, store):
    url, _ = sso.begin_login("okta", REDIRECT, login_hint="alice@example.com")
    assert "login_hint=alice%40example.com" in url
    by_id = store.get_by_unique("sso_connections", "okta").id
    assert sso.begin_login(by_id, REDIRECT)[0].startswith(ISSUER)
    assert sso.begin_login("okta", "http://localhost:8080/callback")[0]
    for bad in ("http://trailgrep.example.com/callback", "javascript:alert(1)", "", None):
        with pytest.raises(SsoError):
            sso.begin_login("okta", bad)
    with pytest.raises(SsoError) as caught:
        sso.begin_login("nope", REDIRECT)
    assert caught.value.reason == "unknown_connection" and caught.value.status == 404


def test_disabled_connection_cannot_be_used_and_is_not_listed(sso, store, connection):
    assert sso.connections() == [{"id": connection.id, "name": "okta"}]
    store.patch("sso_connections", connection.id, {"enabled": False})
    assert sso.connections() == []
    with pytest.raises(SsoError):
        sso.begin_login("okta", REDIRECT)


def test_endpoints_set_on_the_connection_skip_discovery(auth, store, idp):
    store.create("sso_connections", connection_body(
        name="manual", authorization_endpoint="https://login.example.com/auth",
        token_endpoint=ISSUER + "/token", jwks_uri=ISSUER + "/keys"))
    sso = SingleSignOn(auth, idp)
    url, _ = sso.begin_login("manual", REDIRECT)
    assert url.startswith("https://login.example.com/auth?") and idp.requests == []


def test_pure_functions_work_without_a_store(idp, clock):
    settings = connection_body()
    cache = oidc.ProviderCache(clock=clock)
    start = oidc.begin_login(settings, REDIRECT, clock(), idp, cache)
    idp.authorize(start.url)
    identity = oidc.finish_login(settings, start.pending(), {"state": start.state,
                                                             "code": "good-code"},
                                 idp, cache, clock())
    assert (identity.issuer, identity.subject) == (ISSUER, "idp-user-1")
    assert identity.username == "alice@example.com" and identity.groups == ["secops"]
    assert identity.display_name == "Alice Example" and identity.email_verified is True


# --- finish_login: the good path --------------------------------------------------------------

def test_sign_in_creates_the_user_and_a_session(sso, idp, auth, store):
    result = sign_in(sso, idp, ip="198.51.100.7", user_agent="tests")
    assert result.created and result.roles == ["reader", "analyst"]
    principal = result.principal
    assert principal.kind == "user" and principal.username == "alice@example.com"
    assert principal.via == "sso" and principal.ip == "198.51.100.7"
    user = store.get("users", result.user_id)
    assert user.body["source"] == "sso" and user.body["email"] == "alice@example.com"
    assert user.body["display_name"] == "Alice Example" and user.body["roles"] == []
    assert user.body["sso"]["subject"] == "idp-user-1" and user.body["sso"]["issuer"] == ISSUER
    again = auth.authenticate(session_token=result.session_token)
    assert again.user_id == result.user_id
    assert auth.access.role_names(principal) == ["reader", "analyst"]
    assert auth.access.allowed(principal, "alerts:write")
    with pytest.raises(Unauthenticated):                      # no password was set
        auth.login("alice@example.com", PASSWORD)


def test_token_request_carries_the_code_the_verifier_and_client_authentication(sso, idp, store):
    url, state = sso.begin_login("okta", REDIRECT)
    idp.authorize(url)
    verifier = store.get_by_unique("sso_logins", state, private=True).body["code_verifier"]
    sso.finish_login({"state": state, "code": "good-code"})
    request = [item for item in idp.requests if item.url.endswith("/token")][0]
    form = dict(urllib.parse.parse_qsl(request.body.decode()))
    assert request.method == "POST"
    assert form == {"grant_type": "authorization_code", "code": "good-code",
                    "redirect_uri": REDIRECT, "code_verifier": verifier,
                    "client_id": CLIENT_ID}
    expected = base64.b64encode(("%s:%s" % (CLIENT_ID, urllib.parse.quote(CLIENT_SECRET, safe="")))
                                .encode()).decode()
    assert request.headers["Authorization"] == "Basic " + expected


def test_client_secret_post_and_public_clients(auth, store, idp):
    store.create("sso_connections", connection_body(name="post",
                                                    token_auth_method="client_secret_post"))
    store.create("sso_connections", connection_body(name="public", client_secret=None))
    sso = SingleSignOn(auth, idp)
    sign_in(sso, idp, name="post")
    posted = [item for item in idp.requests if item.url.endswith("/token")][-1]
    assert "Authorization" not in posted.headers
    assert dict(urllib.parse.parse_qsl(posted.body.decode()))["client_secret"] == CLIENT_SECRET
    sign_in(sso, idp, name="public")
    public = [item for item in idp.requests if item.url.endswith("/token")][-1]
    assert "Authorization" not in public.headers and b"client_secret" not in public.body


def test_client_secret_is_stored_encrypted_and_read_back_redacted(store, connection):
    shown = store.get("sso_connections", connection.id).body["client_secret"]
    assert shown["has_secret"] is True and CLIENT_SECRET not in json.dumps(shown)
    assert CLIENT_SECRET not in json.dumps([item.to_dict() for item in
                                            store.list("sso_connections")])


def test_wrong_pkce_verifier_fails_at_the_provider(sso, idp):
    url, state = sso.begin_login("okta", REDIRECT)
    idp.authorize(url)
    idp.challenge = oidc.pkce_challenge("some-other-verifier")
    with pytest.raises(SsoError) as caught:
        sso.finish_login({"state": state, "code": "good-code"})
    assert caught.value.reason == "code_exchange_failed"


# --- key and metadata caching ----------------------------------------------------------------

def test_discovery_and_keys_are_fetched_once_and_cached(sso, idp, clock):
    sign_in(sso, idp)
    sign_in(sso, idp)
    assert idp.count("/.well-known/openid-configuration") == 1 and idp.count("/keys") == 1
    clock.advance(3601)                                       # cache lifetime is one hour
    sign_in(sso, idp)
    assert idp.count("/.well-known/openid-configuration") == 2 and idp.count("/keys") == 2


def test_rotated_signing_key_is_picked_up_with_a_rate_limit(sso, idp, clock):
    sign_in(sso, idp)
    idp.jwks = {"keys": [keys.jwk(OTHER_N, OTHER_E, kid="test-key-2")]}
    idp.signing = (OTHER_N, OTHER_D, "test-key-2")
    clock.advance(10)
    failure(sso, idp, "unknown_key", TokenError)            # refreshed less than a minute ago
    assert idp.count("/keys") == 1
    clock.advance(60)
    assert sign_in(sso, idp).principal.username == "alice@example.com"
    assert idp.count("/keys") == 2


def test_flood_of_tokens_with_unknown_keys_does_not_flood_the_provider(sso, idp, clock):
    sign_in(sso, idp)
    clock.advance(120)
    idp.signing = (OTHER_N, OTHER_D, "unknown-kid")
    for _ in range(5):
        failure(sso, idp, "unknown_key", TokenError)
    assert idp.count("/keys") == 2                            # one forced refresh, not five


# --- state --------------------------------------------------------------------------------------

def test_unknown_missing_or_malformed_state_is_refused(sso, idp):
    url, state = sso.begin_login("okta", REDIRECT)
    idp.authorize(url)
    for params in ({"state": "made-up", "code": "good-code"}, {"code": "good-code"},
                   {"state": "", "code": "good-code"}, {"state": ["x"], "code": "good-code"},
                   {"state": state + "x", "code": "good-code"}, {}, None):
        with pytest.raises(SsoError) as caught:
            sso.finish_login(params)
        assert caught.value.reason == "bad_state"
    assert not [item for item in idp.requests if item.url.endswith("/token")]
    assert sso.finish_login({"state": state, "code": "good-code"}).created  # still usable


def test_state_works_only_once(sso, idp):
    url, state = sso.begin_login("okta", REDIRECT)
    idp.authorize(url)
    sso.finish_login({"state": state, "code": "good-code"})
    with pytest.raises(SsoError) as caught:
        sso.finish_login({"state": state, "code": "good-code"})
    assert caught.value.reason == "bad_state"


def test_state_expires_after_ten_minutes(sso, idp, clock, store):
    url, state = sso.begin_login("okta", REDIRECT)
    idp.authorize(url)
    clock.advance(601)
    with pytest.raises(SsoError) as caught:
        sso.finish_login({"state": state, "code": "good-code"})
    assert caught.value.reason == "state_expired"
    sso.begin_login("okta", REDIRECT)                         # starting again cleans up
    assert store.count("sso_logins") == 1


def test_browser_state_ties_the_login_to_the_browser_that_started_it(sso, idp):
    url, state = sso.begin_login("okta", REDIRECT)
    idp.authorize(url)
    with pytest.raises(SsoError) as caught:                   # the victim's browser has no cookie
        sso.finish_login({"state": state, "code": "good-code"}, browser_state="other")
    assert caught.value.reason == "bad_state"
    assert sso.finish_login({"state": state, "code": "good-code"}, browser_state=state).created


def test_provider_error_and_missing_code(sso, idp, store):
    url, state = sso.begin_login("okta", REDIRECT)
    with pytest.raises(SsoError) as caught:
        sso.finish_login({"state": state, "error": "access_denied"})
    assert caught.value.reason == "provider_denied"
    url, state = sso.begin_login("okta", REDIRECT)
    with pytest.raises(SsoError) as caught:
        sso.finish_login({"state": state})
    assert caught.value.reason == "missing_code"
    assert store.count("users") == 0 and store.count("sessions") == 0


def test_wrong_code_or_provider_refusal(sso, idp):
    failure(sso, idp, "code_exchange_failed", code="stolen-or-reused-code")
    idp.token_status, idp.token_error = 400, "invalid_client"
    error = failure(sso, idp, "code_exchange_failed")
    assert "invalid_client" in error.message and CLIENT_SECRET not in error.message


# --- bad ID tokens through the whole flow --------------------------------------------------

@pytest.mark.parametrize("changes, reason", [
    ({"nonce": "nonce-from-another-login"}, "bad_nonce"),
    ({"iss": "https://evil.example.com"}, "bad_issuer"),
    ({"aud": "another-client"}, "bad_audience"),
    ({"exp": NOW - 3600, "iat": NOW - 7200}, "expired"),
    ({"iat": NOW + 3600}, "bad_iat"),
    ({"sub": ""}, "bad_subject"),
])
def test_id_token_with_wrong_claims_is_refused(sso, idp, store, changes, reason):
    idp.claims = changes
    failure(sso, idp, reason, TokenError)
    assert store.count("users") == 0 and store.count("sessions") == 0


def test_id_token_signed_by_someone_else_is_refused(sso, idp, store):
    idp.signing = (OTHER_N, OTHER_D, "test-key-1")           # right kid, wrong key
    failure(sso, idp, "bad_signature", TokenError)
    assert store.count("users") == 0 and store.count("sessions") == 0


def test_unsigned_id_token_is_refused(sso, idp, store):
    url, state = sso.begin_login("okta", REDIRECT)
    query = idp.authorize(url)
    idp.id_token = keys.segments({"alg": "none"}, claims(nonce=query["nonce"])) + "."
    with pytest.raises(TokenError) as caught:
        sso.finish_login({"state": state, "code": "good-code"})
    assert caught.value.reason == "alg_none" and store.count("users") == 0


def test_hs256_id_token_made_from_the_public_key_is_refused(sso, idp, store):
    url, state = sso.begin_login("okta", REDIRECT)
    query = idp.authorize(url)
    public = json.dumps(keys.jwk(KEY_N, KEY_E)).encode()
    idp.id_token = keys.make_hs256(claims(nonce=query["nonce"]), public)
    with pytest.raises(TokenError) as caught:
        sso.finish_login({"state": state, "code": "good-code"})
    assert caught.value.reason == "alg_mismatch" and store.count("users") == 0


def test_hs256_id_token_made_from_the_client_secret_is_refused_on_an_rs256_connection(
        sso, idp, store):
    url, state = sso.begin_login("okta", REDIRECT)
    query = idp.authorize(url)
    idp.id_token = keys.make_hs256(claims(nonce=query["nonce"]), CLIENT_SECRET.encode())
    with pytest.raises(TokenError) as caught:
        sso.finish_login({"state": state, "code": "good-code"})
    assert caught.value.reason == "alg_mismatch"


def test_hs256_connection_verifies_with_the_client_secret(auth, store, idp):
    store.create("sso_connections", connection_body(name="hs", id_token_alg="HS256"))
    sso = SingleSignOn(auth, idp)
    url, state = sso.begin_login("hs", REDIRECT)
    query = idp.authorize(url)
    idp.id_token = keys.make_hs256(claims(nonce=query["nonce"]), CLIENT_SECRET.encode())
    assert sso.finish_login({"state": state, "code": "good-code"}).created
    assert idp.count("/keys") == 0
    # The same connection refuses an RS256 token and a token keyed with something else.
    for token in (keys.make_rs256(claims(nonce="x"), KEY_N, KEY_D),
                  keys.make_hs256(claims(nonce="x"), b"k" * 40)):
        url, state = sso.begin_login("hs", REDIRECT)
        idp.authorize(url)
        idp.id_token = token
        with pytest.raises(TokenError):
            sso.finish_login({"state": state, "code": "good-code"})
    with pytest.raises(ValidationError):                       # HS256 needs a secret
        store.create("sso_connections", connection_body(name="hs2", id_token_alg="HS256",
                                                        client_secret=None))


def test_missing_id_token_or_unreadable_token_response(sso, idp):
    real = idp.__call__

    def without_id_token(request):
        response = real(request)
        if request.url.endswith("/token"):
            response.body = b'{"access_token": "at-123"}'
        return response

    broken = SingleSignOn(sso.auth, without_id_token)
    url, state = broken.begin_login("okta", REDIRECT)
    with pytest.raises(SsoError) as caught:
        broken.finish_login({"state": state, "code": "good-code"})
    assert caught.value.reason == "missing_id_token"


# --- provider trouble -------------------------------------------------------------------------

def test_discovery_for_another_issuer_is_refused(auth, store, connection, clock):
    idp = FakeIdp(clock)
    idp.metadata = lambda: {"issuer": "https://evil.example.com",
                            "authorization_endpoint": "https://evil.example.com/authorize",
                            "token_endpoint": "https://evil.example.com/token",
                            "jwks_uri": "https://evil.example.com/keys"}
    with pytest.raises(SsoError) as caught:
        SingleSignOn(auth, idp).begin_login("okta", REDIRECT)
    assert caught.value.reason == "bad_configuration"


def test_plain_http_endpoints_from_discovery_are_refused(auth, store, connection, clock):
    idp = FakeIdp(clock)
    idp.metadata = lambda: {"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize",
                            "token_endpoint": "http://idp.example.com/token",
                            "jwks_uri": ISSUER + "/keys"}
    with pytest.raises(SsoError) as caught:
        SingleSignOn(auth, idp).begin_login("okta", REDIRECT)
    assert caught.value.reason == "bad_configuration"


def test_unreachable_provider_is_a_502_and_not_a_crash(auth, store, connection):
    def down(request):
        raise OSError("connection refused")

    def error_page(request):
        from trailgrep.auth.http import HttpResponse
        return HttpResponse(503, b"<html>down</html>")

    for transport, reason in ((down, "provider_unreachable"), (error_page, "provider_error")):
        with pytest.raises(SsoError) as caught:
            SingleSignOn(auth, transport).begin_login("okta", REDIRECT)
        assert caught.value.reason == reason and caught.value.status == 502
    with pytest.raises(SsoError):                              # no transport at all
        SingleSignOn(auth).finish_login({"state": "x", "code": "y"})


# --- users, groups and roles ------------------------------------------------------------------

def test_second_sign_in_finds_the_same_user_by_subject(sso, idp, store):
    first = sign_in(sso, idp)
    idp.claims = {"email": "alice.renamed@example.com"}        # the address changed upstream
    second = sign_in(sso, idp)
    assert second.user_id == first.user_id and not second.created
    assert store.count("users") == 1
    assert store.get("users", first.user_id).body["username"] == "alice@example.com"


def test_groups_claim_maps_to_roles_and_is_refreshed_at_every_sign_in(sso, idp, auth, store):
    first = sign_in(sso, idp)
    assert first.roles == ["reader", "analyst"]
    idp.claims = {"groups": ["detection", "ghosts", "unmapped"]}
    second = sign_in(sso, idp)
    assert second.roles == ["reader", "detection_engineer"]   # analyst is gone, ghosts ignored
    assert auth.access.role_names(first.principal) == ["reader", "detection_engineer"]
    assert not auth.access.allowed(first.principal, "alerts:write")  # the old session too
    idp.claims = {"groups": None}
    assert sign_in(sso, idp).roles == ["reader"]
    assert store.get("users", first.user_id).body["sso_roles"] == ["reader"]


def test_roles_given_by_an_administrator_survive_sign_in(sso, idp, auth, store):
    first = sign_in(sso, idp)
    auth.set_roles(first.user_id, ["detection_engineer"])
    sign_in(sso, idp)
    assert store.get("users", first.user_id).body["roles"] == ["detection_engineer"]
    assert auth.access.role_names(first.principal) == ["detection_engineer", "reader", "analyst"]


def test_custom_claims_for_user_name_and_groups(auth, store, idp):
    store.create("sso_connections", connection_body(
        name="entra", username_claim="preferred_username", groups_claim="roles",
        group_role_map={"SecOps.Analyst": ["analyst"]}, default_roles=[]))
    sso = SingleSignOn(auth, idp)
    idp.claims = {"preferred_username": "alice.upn@example.com", "roles": "SecOps.Analyst"}
    result = sign_in(sso, idp, name="entra")
    assert result.principal.username == "alice.upn@example.com" and result.roles == ["analyst"]
    idp.claims = {"sub": "idp-user-2", "preferred_username": None}
    with pytest.raises(SsoError) as caught:
        sign_in(sso, idp, name="entra")
    assert caught.value.reason == "missing_username"


def test_sign_in_without_any_mapped_role_grants_nothing(auth, store, idp):
    store.create("sso_connections", connection_body(name="bare", default_roles=None,
                                                    group_role_map=None))
    result = sign_in(SingleSignOn(auth, idp), idp, name="bare")
    assert result.roles == [] and auth.access.permissions(result.principal) == []
    assert not auth.access.data_scope(result.principal)


def test_jit_can_be_turned_off(auth, store, idp):
    store.create("sso_connections", connection_body(name="strict", jit=False))
    sso = SingleSignOn(auth, idp)
    failure(sso, idp, "no_account", name="strict")
    assert store.count("users") == 0
    auth.create_user("alice@example.com", source="scim", external_id="okta-1")
    result = sign_in(sso, idp, name="strict")
    assert not result.created and store.count("users") == 1


def test_local_account_is_not_adopted_by_name_unless_allowed(auth, store, idp, connection):
    local = auth.create_user("alice@example.com", PASSWORD, roles=["admin"])
    sso = SingleSignOn(auth, idp)
    error = failure(sso, idp, "account_conflict")
    assert error.status == 409 and "sso" not in store.get("users", local.id).body
    store.patch("sso_connections", connection.id, {"link_local_users": True})
    result = sign_in(sso, idp)
    assert result.user_id == local.id and not result.created
    assert auth.access.role_names(result.principal) == ["admin", "reader", "analyst"]


def test_user_name_that_belongs_to_another_identity_is_a_conflict(sso, idp, store):
    sign_in(sso, idp)
    idp.claims = {"sub": "idp-user-2"}                         # same email, another subject
    failure(sso, idp, "account_conflict")
    assert store.count("users") == 1


def test_disabled_user_cannot_sign_in_through_sso(sso, idp, auth, store):
    first = sign_in(sso, idp)
    auth.disable_user(first.user_id)
    error = failure(sso, idp, "account_disabled")
    assert error.status == 403 and store.count("sessions") == 0
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=first.session_token)


def test_allowed_domains_and_unverified_email(auth, store, idp):
    store.create("sso_connections", connection_body(name="google",
                                                    allowed_domains=["Example.com"]))
    sso = SingleSignOn(auth, idp)
    assert sign_in(sso, idp, name="google").created
    idp.claims = {"sub": "idp-user-2", "email": "mallory@example.net"}
    failure(sso, idp, "domain_not_allowed", name="google")
    idp.claims = {"sub": "idp-user-3", "email": "mallory@example.com.evil.example.net"}
    failure(sso, idp, "domain_not_allowed", name="google")
    idp.claims = {"sub": "idp-user-4", "email": "bob@example.com", "email_verified": False}
    failure(sso, idp, "email_not_verified", name="google")
    assert store.count("users") == 1


# --- audit ----------------------------------------------------------------------------------------

def test_sign_ins_and_failures_are_audited_without_secrets(sso, idp, store, connection):
    store.ack_audit([event["id"] for event in store.drain_audit()])
    result = sign_in(sso, idp, ip="198.51.100.7")
    idp.claims = {"iss": "https://evil.example.com"}
    failure(sso, idp, "bad_issuer", TokenError, ip="203.0.113.9")
    events = store.drain_audit()
    by_action = {}
    for event in events:
        by_action.setdefault(event["action"], []).append(event)
    login = by_action["auth.login"][0]
    assert login["outcome"] == "success" and login["actor"]["id"] == result.user_id
    assert login["detail"]["via"] == "sso" and login["detail"]["connection"] == connection.id
    assert login["detail"]["created"] is True and login["detail"]["roles"] == ["reader", "analyst"]
    failed = by_action["auth.sso"][0]
    assert failed["outcome"] == "failure" and failed["detail"]["reason"] == "bad_issuer"
    assert failed["actor"]["ip"] == "203.0.113.9"
    assert by_action["user.create"][0]["actor"]["type"] == "sso"
    text = json.dumps(events)
    for secret in (CLIENT_SECRET, "good-code", "at-123", "eyJ"):
        assert secret not in text


def test_saml_connections_are_refused_with_a_pointer_to_oidc(store):
    with pytest.raises(ValidationError) as caught:
        store.create("sso_connections", {"name": "saml", "type": "saml",
                                         "issuer": ISSUER, "client_id": "x"})
    assert "SAML is not supported" in caught.value.message and "OIDC" in caught.value.message
    for body in (connection_body(issuer="http://idp.example.com"),
                 connection_body(client_id=None), connection_body(group_role_map={"g": "admin"}),
                 connection_body(id_token_alg="none"), connection_body(jit="no")):
        with pytest.raises(ValidationError):
            store.create("sso_connections", body)
