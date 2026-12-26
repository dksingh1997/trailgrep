"""Helpers for the auth tests that go through the whole server (`App.handle`).

They reuse the server tests' app and browser-like client. Nothing opens a socket.
"""

import os
import sys

_SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server")
if _SERVER not in sys.path:
    sys.path.append(_SERVER)

from server_testlib import (ADMIN, PASSWORD, Client, actions, audit_events,  # noqa: E402
                            error_code, error_message, header, headers_named, make_app)

from trailgrep.auth import totp  # noqa: E402

__all__ = ["ADMIN", "PASSWORD", "Client", "actions", "audit_events", "error_code",
           "error_message", "header", "headers_named", "make_app", "code", "cookie",
           "enroll", "sign_in", "half_sign_in", "new_user", "tick"]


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
