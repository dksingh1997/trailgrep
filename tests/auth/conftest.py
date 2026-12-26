"""Fixtures shared by the auth tests."""

import pytest
from auth_testlib import Clock

from trailgrep.auth import Auth
from trailgrep.store import Store

# Password hashing in tests uses few rounds so the suite stays fast. The default of
# 600,000 rounds is checked in test_auth_passwords.py.
FAST = {"password_iterations": 1000}


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    opened = Store(str(tmp_path / "trailgrep.db"), clock=clock,
                   env={"TRAILGREP_SECRET_KEY": "test-secret-key-for-unit-tests-only"})
    yield opened
    opened.close()


@pytest.fixture
def auth(store):
    return Auth(store, FAST)


@pytest.fixture
def access(auth):
    return auth.access


# --- the whole server, for the tests of sign-in through `App.handle` ----------------------


@pytest.fixture
def app(tmp_path, clock):
    import auth_flowlib as flow
    made = flow.make_app(tmp_path, clock=clock)
    made.clock = clock
    yield made
    made.close()


@pytest.fixture
def admin(app):
    """A browser signed in as the first administrator (created through setup)."""
    import auth_flowlib as flow
    client = flow.Client(app)
    response = client.setup()
    assert response.status == 201, response.data()
    client.user_id = response.json_body()["user"]["id"]
    return client


@pytest.fixture
def member(app, admin):
    """`member("ann@example.com", "analyst")`: create a user with roles and sign them in."""
    import auth_flowlib as flow

    def make(username, *roles):
        ident = flow.new_user(admin, username, *roles)
        client = flow.Client(app)
        signed_in = client.login(username)
        assert signed_in.status == 200, signed_in.data()
        client.user_id = ident
        return client
    return make
