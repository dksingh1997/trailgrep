"""Helpers shared by the auth tests: a hand-moved clock and a fake identity provider.

Nothing here opens a network connection. The fake provider is a transport: a callable
that takes a request object and returns a response object.
"""

import json
import urllib.parse

import auth_testkeys as keys
from auth_testkey_data import KEY_D, KEY_E, KEY_N

from trailgrep.auth.http import HttpResponse
from trailgrep.auth.oidc import pkce_challenge

# 2026-12-20T12:00:00Z
NOW = 1797768000.0
PASSWORD = "correct horse battery staple"
ISSUER = "https://idp.example.com"
CLIENT_ID = "trailgrep-client"
CLIENT_SECRET = "client-secret-with-at-least-32-bytes!!"
REDIRECT = "https://trailgrep.example.com/v1/auth/oidc/callback"


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds
        return self.now


def claims(now=NOW, **changes):
    """ID token claims for alice, valid at `now`."""
    base = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "idp-user-1", "iat": now - 5,
            "exp": now + 300, "email": "alice@example.com", "email_verified": True,
            "name": "Alice Example", "groups": ["secops"]}
    base.update(changes)
    return {key: value for key, value in base.items() if value is not None}


class FakeIdp:
    """An OpenID provider in memory: discovery, JWKS and the token endpoint."""

    def __init__(self, clock, issuer=ISSUER):
        self.clock = clock
        self.issuer = issuer
        self.requests = []
        self.jwks = {"keys": [keys.jwk(KEY_N, KEY_E)]}
        self.signing = (KEY_N, KEY_D, "test-key-1")
        self.claims = {}          # extra or replaced claims for the next ID token
        self.id_token = None      # a ready-made token to return instead of signing one
        self.token_status = 200
        self.token_error = None
        self.expected_code = "good-code"
        self.nonce = None         # set by the test from the authorization URL
        self.challenge = None

    def metadata(self):
        return {"issuer": self.issuer,
                "authorization_endpoint": self.issuer + "/authorize",
                "token_endpoint": self.issuer + "/token",
                "jwks_uri": self.issuer + "/keys"}

    def count(self, suffix):
        return sum(1 for request in self.requests if request.url.endswith(suffix))

    def authorize(self, url):
        """Play the browser: read the authorization URL the product built."""
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        self.nonce = query.get("nonce")
        self.challenge = query.get("code_challenge")
        return query

    def __call__(self, request):
        self.requests.append(request)
        if request.url == self.issuer + "/.well-known/openid-configuration":
            return HttpResponse(200, json.dumps(self.metadata()).encode())
        if request.url == self.issuer + "/keys":
            return HttpResponse(200, json.dumps(self.jwks).encode())
        if request.url == self.issuer + "/token":
            form = dict(urllib.parse.parse_qsl(request.body.decode("ascii")))
            if self.token_status != 200:
                return HttpResponse(self.token_status, json.dumps(
                    {"error": self.token_error or "invalid_grant"}).encode())
            if form.get("code") != self.expected_code:
                return HttpResponse(400, b'{"error": "invalid_grant"}')
            if self.challenge and pkce_challenge(form.get("code_verifier", "")) != self.challenge:
                return HttpResponse(400, b'{"error": "invalid_grant", "detail": "pkce"}')
            token = self.id_token
            if token is None:
                body = claims(self.clock(), nonce=self.nonce)
                body.update(self.claims)
                n, d, kid = self.signing
                token = keys.make_rs256({k: v for k, v in body.items() if v is not None},
                                        n, d, kid)
            return HttpResponse(200, json.dumps({"id_token": token, "token_type": "Bearer",
                                                 "access_token": "at-123"}).encode())
        return HttpResponse(404, b"{}")
