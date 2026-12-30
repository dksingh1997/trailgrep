"""The client and a restore that holds the credentials of the backup.

After `trailgrep restore` into a data directory without a store, an API key of the
backup is refused with 401 `credentials_held` until an administrator releases the keys
and users of the backup (`tests/server/test_server_restore_held.py`). A program that
uses the SDK must be able to tell that from a key that is wrong, and
`Client.acknowledge_restore` is the release for a client whose key is not held.

The real app on a temp folder with the fake engine, each request authenticated as the
server does it. No socket.
"""

import pytest

from trailgrep.sdk import ApiError, Client, LocalTransport
from trailgrep.server import backup as engine

from sdk_testlib import SECRET_KEY, Clock, make_app

ADMIN_KEY = "tgk_" + "0123456789abcdef" * 2
ENV = {"TRAILGREP_SECRET_KEY": SECRET_KEY, "TRAILGREP_ADMIN_API_KEY": ADMIN_KEY}
ANN = "ann@example.com"
PASSWORD = "walnut-tram-Signal-88"
HOUR = 3600


def client(app, key=None):
    """A client that sends `key`, or signs in later, as over HTTP."""
    return Client(api_key=key or "", transport=LocalTransport(app, authenticate=True), env={})


@pytest.fixture
def moved(tmp_path):
    """A workspace with `ann`, her password and her API key, restored from its backup
    on a new machine. Yields `(the app there, ann's key)`."""
    clock = Clock()
    app = make_app(tmp_path, env=dict(ENV), clock=clock)
    try:
        root = client(app, ADMIN_KEY)
        user = root.post("/v1/users", {"username": ANN, "password": PASSWORD,
                                       "roles": ["admin"]})
        made = root.post("/v1/api-keys", {"name": "ci", "user_id": user["id"],
                                          "roles": ["admin"]})
        assert client(app, made["key"]).me()["user"]["username"] == ANN
        engine.backup(str(tmp_path / "data"), str(tmp_path / "night.tar.gz"), now=clock())
    finally:
        app.close()
    clock.now += HOUR
    engine.restore(str(tmp_path / "night.tar.gz"), str(tmp_path / "new" / "data"),
                   now=clock(), by="operator@example.com")
    clock.now += HOUR
    app = make_app(tmp_path / "new", env=dict(ENV), clock=clock)
    yield app, made["key"]
    app.close()


def refused(call, *args):
    with pytest.raises(ApiError) as caught:
        call(*args)
    return caught.value


def test_a_held_key_raises_an_error_that_says_so(moved):
    app, key = moved
    held = client(app, key)
    for call in (held.me, held.status, held.acknowledge_restore):
        error = refused(call)
        assert (error.status, error.code) == (401, "credentials_held")
        assert error.message.startswith("This API key is held. ")
        assert "trailgrep admin acknowledge-restore" in error.message
    # A key that is wrong is told what it was told before.
    wrong = refused(client(app, "tgk_" + "f" * 32).me)
    assert wrong.status == 401 and wrong.code != "credentials_held"
    # And so is the password of a held account.
    signed_out = client(app)
    error = refused(signed_out.login, ANN, PASSWORD)
    assert (error.status, error.code) == (401, "credentials_held")
    assert error.message.startswith("This account is held. ")


def test_acknowledge_restore_releases_with_the_key_of_the_environment(moved):
    app, key = moved
    root = client(app, ADMIN_KEY)
    assert "are held" in root.status()["reasons"]["restore.access"]
    done = root.acknowledge_restore()
    assert done["acknowledged"] is True
    assert done["restore"]["held"] is False
    assert done["restore"]["released"] == {"api_keys": 1, "users": 2}
    assert client(app, key).me()["user"]["username"] == ANN
    signed_in = client(app)
    signed_in.login(ANN, PASSWORD)
    assert signed_in.me()["user"]["username"] == ANN
    assert "restore.access" not in root.status()["reasons"]
    again = root.acknowledge_restore()
    assert again["acknowledged"] is False and again["restore"]["released"] == done[
        "restore"]["released"]
