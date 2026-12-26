"""Helpers for the sharing tests: the whole server (`App.handle`) with the dashboard and
saved-query routes, and people who hold different roles and data scopes.

Reuses the server tests' app and browser-like client. Nothing opens a socket.
"""

import os
import sys

_SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server")
if _SERVER not in sys.path:
    sys.path.append(_SERVER)

from server_testlib import (PASSWORD, Client, audit_events, error_code,  # noqa: E402
                            error_message, make_app)

__all__ = ["PASSWORD", "Client", "audit_events", "error_code", "error_message", "ROLES",
           "make", "person", "board"]

ROUTES = ("core", "auth", "admin", "dashboards", "saved")
SERVICES = ("trailgrep.dashboards.service",)
RIGHTS = ["dashboards:read", "dashboards:write", "query:run"]
# Two teams that read the same index and see different events, a role that only reads,
# and one that holds no dashboard permission at all.
ROLES = [
    {"name": "team-a", "permissions": RIGHTS,
     "data_scope": {"indexes": ["ma*"], "restriction_filter": "team=a"}},
    {"name": "team-b", "permissions": RIGHTS,
     "data_scope": {"indexes": ["ma*"], "restriction_filter": "team=b"}},
    {"name": "everything", "permissions": RIGHTS, "data_scope": {"indexes": ["*"]}},
    {"name": "looker", "permissions": ["dashboards:read"], "data_scope": {"indexes": ["ma*"]}},
]


def make(tmp_path):
    """(app, the first administrator's browser), with the roles above."""
    app = make_app(tmp_path, route_modules=ROUTES, service_modules=SERVICES)
    admin = Client(app)
    response = admin.setup()
    assert response.status == 201, response.data()
    admin.user_id = response.json_body()["user"]["id"]
    for role in ROLES:
        created = admin.post("/v1/roles", role)
        assert created.status == 201, created.data()
    return app, admin


def person(app, admin, name, *roles):
    """A signed-in browser for a new user with these roles."""
    username = "%s@example.com" % name
    created = admin.post("/v1/users", {"username": username, "password": PASSWORD,
                                       "roles": list(roles)})
    assert created.status == 201, created.data()
    client = Client(app)
    signed_in = client.login(username)
    assert signed_in.status == 200, signed_in.data()
    client.user_id = created.json_body()["id"]
    client.username = username
    return client


def board(client, **body):
    """Create a dashboard as `client` and return it as the API shows it."""
    body.setdefault("name", "Team activity")
    body.setdefault("panels", [
        {"title": "Team a events", "chart": "stat", "query": "team=a | count"},
        {"title": "All events", "chart": "stat", "query": "msg:* | count"},
        {"title": "By team", "chart": "bar", "query": "msg:* | stats count() by team"}])
    response = client.post("/v1/dashboards", body)
    assert response.status == 201, response.data()
    return response.json_body()
