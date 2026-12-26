"""Fixtures for the server tests: an `App` over a temp store and the fake engine, and
callers that sign in through `App.handle`."""

import pytest
from server_testlib import ADMIN, PASSWORD, Client, Clock, make_app


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def logs():
    return []


@pytest.fixture
def app(tmp_path, logs, clock):
    made = make_app(tmp_path, logs, clock)
    yield made
    made.close()


@pytest.fixture
def admin(app):
    """A browser signed in as the first administrator (created through setup)."""
    client = Client(app)
    response = client.setup()
    assert response.status == 201, response.data()
    return client


@pytest.fixture
def member(app, admin):
    """`member("ann@example.com", "analyst")`: create a user with roles and sign them in."""
    def make(username, *roles):
        created = admin.post("/v1/users", {"username": username, "password": PASSWORD,
                                           "roles": list(roles)})
        assert created.status == 201, created.data()
        client = Client(app)
        signed_in = client.login(username)
        assert signed_in.status == 200, signed_in.data()
        client.user_id = created.json_body()["id"]
        return client
    return make


__all__ = ["ADMIN"]
