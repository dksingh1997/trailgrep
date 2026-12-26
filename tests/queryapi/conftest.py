"""Fixtures for the query API tests: a FakeApp with a clock, the three route modules on
one router and principals with chosen roles."""

import pytest
from queryapi_testlib import Clock, make_events

from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(clock):
    made = FakeApp(now=clock)
    made.engine.add("prod", make_events())
    made.engine.add("secret", make_events(10, index_tag="secret"))
    yield made
    service = made.services.get("queryapi")
    if service is not None:
        service.stop()


@pytest.fixture
def router():
    from trailgrep.api.routes import indexes, query, saved
    made = Router()
    for module in (query, indexes, saved):
        module.register(made)
    return made


@pytest.fixture
def user(app):
    """`user("ann", "analyst")` or `user("pat", permissions=[...], indexes=[...])`:
    a signed-in principal holding built-in roles or one custom role."""
    def make(username, *roles, **custom):
        names = list(roles)
        if custom:
            name = "role-%s" % username
            body = {"name": name, "permissions": custom.get("permissions", []),
                    "indexes": custom.get("indexes", ["*"])}
            for extra in ("restriction_filter", "masked_fields"):
                if custom.get(extra):
                    body[extra] = custom[extra]
            app.store.create("roles", body)
            names.append(name)
        record = app.auth.create_user(username, roles=names)
        return Principal("user", user_id=record.id, username=username)
    return make


@pytest.fixture
def api(app, router):
    """`api("POST", "/v1/query", {...}, principal=...)` -> Response."""
    def send(method, url, body=None, principal=None, **options):
        return call(app, router, method, url, body, principal=principal, **options)
    return send
