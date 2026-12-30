"""Helpers for the auth tests that go through the whole server (`App.handle`).

They reuse the server tests' app and browser-like client. Nothing opens a socket.
"""

import os
import sys
import urllib.parse

_SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server")
if _SERVER not in sys.path:
    sys.path.append(_SERVER)

from server_testlib import (ADMIN, PASSWORD, Client, actions, audit_events,  # noqa: E402
                            error_code, error_message, header, headers_named, make_app)

from trailgrep.auth import totp  # noqa: E402

__all__ = ["ADMIN", "PASSWORD", "Client", "actions", "audit_events", "error_code",
           "error_message", "header", "headers_named", "make_app", "code", "cookie",
           "enroll", "sign_in", "half_sign_in", "new_user", "tick", "Directory",
           "SCIM_USER", "SCIM_GROUP", "SCIM_PATCH", "scim_patch"]

SCIM_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
SCIM_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


def code(app, secret, offset=0):
    """The code an authenticator app shows now (offset: time steps from now)."""
    return totp.code_at(secret, totp.step_at(app.now()) + offset)


def tick(app, seconds=30):
    """Move the app's test clock on (by default to the next 30-second code)."""
    (getattr(app, "clock", None) or app._clock).advance(seconds)


def cookie(response, name):
    """The whole `Set-Cookie` value that sets or clears the cookie `name`, or None."""
    for value in headers_named(response, "set-cookie"):
        if value.split("=", 1)[0] == name:
            return value
    return None


def new_user(admin, username, *roles):
    created = admin.post("/v1/users", {"username": username, "password": PASSWORD,
                                       "roles": list(roles) or ["analyst"]})
    assert created.status == 201, created.data()
    return created.json_body()["id"]


def enroll(app, client, password=PASSWORD):
    """Turn two-step sign-in on from a signed-in browser. Returns (secret, recovery
    codes). The clock moves one step on, so the next code is a fresh one."""
    begun = client.post("/v1/auth/mfa/enroll", {"password": password})
    assert begun.status == 200, begun.data()
    secret = begun.json_body()["secret"]
    done = client.post("/v1/auth/mfa/enroll/confirm", {"code": code(app, secret)})
    assert done.status == 200, done.data()
    tick(app)
    return secret, done.json_body()["recovery_codes"]


def half_sign_in(app, username, password=PASSWORD, ip="198.51.100.7"):
    """The password step for an account that needs a second step. Returns (browser,
    response); the browser holds the half-session cookie and its CSRF token."""
    browser = Client(app, ip=ip)
    response = browser.login(username, password)
    if response.status == 403 and "mfa" in (response.json_body() or {}):
        browser.csrf = response.json_body()["mfa"]["csrf_token"]
    return browser, response


def sign_in(app, username, secret, password=PASSWORD):
    """Both steps. Returns the signed-in browser. The clock moves one step on."""
    browser, response = half_sign_in(app, username, password)
    assert response.status == 403, response.data()
    done = browser.post("/v1/auth/mfa/verify", {"code": code(app, secret)})
    assert done.status == 200, done.data()
    browser.csrf = done.json_body()["csrf_token"]
    tick(app)
    return browser


def scim_patch(*operations):
    """A SCIM PATCH body with these operations, each a dict with `op`, `path` and for
    all but a removal `value`."""
    return {"schemas": [SCIM_PATCH], "Operations": list(operations)}


class Directory(object):
    """The identity provider of a workspace, as its administrator set it up: a fake
    OpenID provider, the connection `okta` that trusts it (with whatever else
    `connection` says) and a SCIM token.

    It is the transport the app talks to the provider through. Every sign-in gets a
    provider state of its own (the nonce, the claims, the code), so two sign-ins can
    be under way at the same moment."""

    def __init__(self, app, admin, clock, **connection):
        from auth_testlib import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeIdp
        self.app, self.clock, self._idp = app, clock, FakeIdp
        self.idp = FakeIdp(clock)
        self._by_code = {}
        app.sso_transport = self
        #: The connection as it was sent, to send again with a change (`PUT`).
        self.settings = dict({"name": "okta", "issuer": ISSUER, "client_id": CLIENT_ID,
                              "client_secret": CLIENT_SECRET}, **connection)
        made = admin.post("/v1/sso-connections", self.settings)
        assert made.status == 201, made.data()
        self.connection = made.json_body()
        issued = admin.post("/v1/scim-tokens", {"name": "okta"})
        assert issued.status == 201, issued.data()
        self.token_id, self.token = issued.json_body()["id"], issued.json_body()["token"]
        #: The provider's SCIM client: it sends the token as its bearer credential.
        self.provider = Client(app, key=self.token)

    def __call__(self, request):
        if request.url.endswith("/token"):
            form = dict(urllib.parse.parse_qsl(request.body.decode("ascii")))
            return self._by_code.get(form.get("code"), self.idp)(request)
        return self.idp(request)

    # --- SCIM, as the provider sends it ---------------------------------------------

    def scim(self, method, path, body=None, server=None):
        return Client(server or self.app, key=self.token).send(
            method, "/scim/v2" + path, body)

    def user(self, username, *values):
        """Provision a user, with these values of the SCIM `roles` attribute."""
        made = self.scim("POST", "/Users", {
            "schemas": [SCIM_USER], "userName": username, "active": True,
            "roles": [{"value": value} for value in values]})
        assert made.status == 201, made.data()
        return made.json_body()["id"]

    def group(self, name, *members):
        made = self.scim("POST", "/Groups", {
            "schemas": [SCIM_GROUP], "displayName": name,
            "members": [{"value": member} for member in members]})
        assert made.status == 201, made.data()
        return made.json_body()["id"]

    # --- sign-in through the provider ------------------------------------------------

    def begin(self, username, **claims):
        """Start a sign-in of `username` and play the browser up to the redirect back
        from the provider. Returns (browser, the callback path to GET, what the
        provider holds for this sign-in: `auth_racelib.in_a_process(idp=...)`)."""
        idp = self._idp(self.clock)
        idp.expected_code = "code-%d" % (len(self._by_code) + 1)
        self._by_code[idp.expected_code] = idp
        browser = Client(self.app)
        started = browser.get("/v1/auth/oidc/start?connection=okta")
        assert started.status == 302, started.data()
        query = idp.authorize(header(started, "location"))
        idp.claims = dict({"sub": "idp-" + username, "email": username,
                           "name": username.split("@")[0].title(), "groups": []}, **claims)
        held = {"code": idp.expected_code, "nonce": idp.nonce, "challenge": idp.challenge,
                "claims": idp.claims}
        return browser, "/v1/auth/oidc/callback?state=%s&code=%s" % (
            query["state"], idp.expected_code), held

    @staticmethod
    def signed_in(browser, back):
        """Assert that the callback signed the browser in; give it the CSRF token and
        `user_id`, as a browser that loaded the app has them."""
        assert back.status == 302 and "error=" not in header(back, "location"), \
            header(back, "location")
        me = browser.get("/v1/me").json_body()
        browser.csrf, browser.user_id = me["csrf_token"], me["user"]["id"]
        return browser

    def sign_in(self, username, **claims):
        """`username` signs in through the provider. Returns their browser."""
        browser, back, _ = self.begin(username, **claims)
        return self.signed_in(browser, browser.get(back))
