"""Fixtures for the lifecycle tests: a FakeApp with a clock, the index, lifecycle and
query route modules on one router, and principals with chosen roles."""

import pytest
from lifecycle_testlib import Clock, make_events

from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(clock):
    made = FakeApp(now=clock)
    made.engine.create_index("main", profile="lean")
    made.engine.add("main", make_events())
    made.engine.add("other", make_events(6, tag="other"))
    yield made
    service = made.services.get("queryapi")
    if service is not None:
        service.stop()


@pytest.fixture
def router():
    from trailgrep.api.routes import indexes, lifecycle, query
    made = Router()
    for module in (query, indexes, lifecycle):
        module.register(made)
    return made


@pytest.fixture
def life(app):
    from trailgrep import lifecycle
    return lifecycle.get(app)


@pytest.fixture
def user(app):
    """`user("ann", "analyst")` or `user("pat", permissions=[...], indexes=[...])`."""
    def make(username, *roles, **custom):
        names = list(roles)
        if custom:
            name = "role-%s" % username
            body = {"name": name, "permissions": custom.get("permissions", []),
                    "indexes": custom.get("indexes", ["*"])}
            app.store.create("roles", body)
            names.append(name)
        record = app.auth.create_user(username, roles=names)
        return Principal("user", user_id=record.id, username=username)
    return make


@pytest.fixture
def api(app, router):
    """`api("POST", "/v1/indexes/main/deletions", {...}, principal=...)` -> Response."""
    def send(method, url, body=None, principal=None, **options):
        return call(app, router, method, url, body, principal=principal, **options)
    return send
