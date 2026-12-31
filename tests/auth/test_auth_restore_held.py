"""The credentials of a backup that was restored where no store says what was revoked.

`trailgrep restore` into a data directory without the store of the workspace has nothing
to compare the backup with, so every credential that came out of the backup is held
until an administrator has released it (`trailgrep.server.restoreaccess`,
`trailgrep.auth.restorehold`). These are the tests of each way in, called as functions
on a store that was backed up and restored into an empty folder with the engine of the
command: an API key, a password, a session, a single sign-on connection, the account it
signs in and a SCIM token.

What each of them holds to: the holder of a credential that is otherwise good is told
that it is held and how that ends; anybody else is told what they were told before; the
refusal is in the audit log where a refused sign-in of that kind always was, with the
reason; what is made after the restore is not held; and the release lets in what is
left, in the store, for every process that reads it.

The tests of the whole server are in `tests/server/test_server_restore_held.py`.
"""

import pytest
from auth_testlib import CLIENT_ID, CLIENT_SECRET, ISSUER, PASSWORD, REDIRECT, FakeIdp

from trailgrep.auth import Auth, CredentialsHeld, Unauthenticated
from trailgrep.auth import sessions as sessions_module
from trailgrep.auth.scim import Scim
from trailgrep.auth.sso import SingleSignOn
from trailgrep.server import backup as engine
from trailgrep.server import restoreaccess
from trailgrep.store import Store

FAST = {"password_iterations": 1000}
SECRET = "test-secret-key-for-unit-tests-only"
ADMIN_KEY = "tgk_" + "0123456789abcdef" * 2
ENV = {"TRAILGREP_SECRET_KEY": SECRET, "TRAILGREP_ADMIN_API_KEY": ADMIN_KEY}
REASON = "held since a restore"
ANN = "ann@example.com"
SCIM_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
#: How long after the backup the restore runs, and the server after that.
HOUR = 3600


class Workspace(object):
    """A workspace with the administrator of the environment, a second administrator
    `ann` with a password and an API key, a single sign-on connection and a SCIM token;
    a backup of it; and the store that `trailgrep restore` makes of that backup in an
    empty data directory."""

    def __init__(self, tmp_path, clock):
        self.tmp_path, self.clock = tmp_path, clock
        (tmp_path / "live").mkdir()
        live = Store(str(tmp_path / "live" / "trailgrep.db"), clock=clock, env=ENV)
        try:
            auth = Auth(live, FAST)
            auth.bootstrap()
            self.ann = auth.create_user(ANN, PASSWORD, roles=["admin"]).id
            self.key, record = auth.keys.create(self.ann, "ci")
            self.key_id = record.id
            self.connection = live.create("sso_connections", {
                "name": "okta", "issuer": ISSUER, "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET, "default_roles": ["reader"]}).id
            self.token, record = Scim(auth).create_token("okta")
            self.token_id = record.id
        finally:
            live.close()
        self.backup = str(tmp_path / "night.tar.gz")
        engine.backup(str(tmp_path / "live"), self.backup, now=clock())
        self._open = []

    def restored(self, name="new", **options):
        """Restore the backup into the folder `name` and open what a server opens."""
        clock = self.clock
        clock.advance(HOUR)
        self.access = engine.restore(self.backup, str(self.tmp_path / name), now=clock(),
                                     by="operator@example.com", **options)["access"]
        clock.advance(HOUR)
        return self.opened(name)

    def opened(self, name="new", env=ENV):
        store = Store(str(self.tmp_path / name / "trailgrep.db"), clock=self.clock, env=env)
        self._open.append(store)
        return store

    def close(self):
        for store in self._open:
            store.close()


@pytest.fixture
def workspace(tmp_path, clock):
    made = Workspace(tmp_path, clock)
    yield made
    made.close()


def failures(store, action):
    """The refusals of `action` in the audit outbox of the store: the detail of each."""
    return [event["detail"] for event in store.drain_audit(5000)
            if event["action"] == action and event["outcome"] == "failure"]


def held(call, *args, **kwargs):
    """The refusal `call` raises, which must be the one of a held credential."""
    with pytest.raises(CredentialsHeld) as caught:
        call(*args, **kwargs)
    error = caught.value
    assert error.code == "credentials_held" and error.status == 401
    assert error.reason == REASON
    assert isinstance(error, Unauthenticated)        # whoever asks for less sees a 401
    assert "trailgrep admin acknowledge-restore" in error.message
    assert "POST /v1/admin/restore/acknowledge" in error.message
    assert "TRAILGREP_ADMIN_API_KEY" in error.message
    return error


# ------------------------------------------------------------------------------ API keys


def test_an_api_key_of_the_backup_is_refused_with_an_error_of_its_own(workspace):
    store = workspace.restored()
    auth = Auth(store, FAST)
    error = held(auth.keys.authenticate, workspace.key, "198.51.100.7")
    assert error.message.startswith("This API key is held. The workspace was restored "
                                    "from a backup made ")
    # It names no other key and no account.
    assert ANN not in error.message and workspace.key_id not in error.message
    assert held(auth.authenticate, "Bearer " + workspace.key).reason == REASON
    recorded = failures(store, "auth.api_key")
    assert [item["reason"] for item in recorded] == [REASON, REASON]
    assert recorded[0]["key_id"] == workspace.key_id
    assert workspace.key not in str(recorded)


def test_a_key_nobody_holds_is_told_nothing_of_the_hold(workspace):
    """A guess, a key that was never there: the answer of before, so that nobody learns
    from it that the workspace was restored."""
    store = workspace.restored()
    auth = Auth(store, FAST)
    for wrong in ("tgk_" + "f" * 32, "not a key", ""):
        with pytest.raises(Unauthenticated) as caught:
            auth.keys.authenticate(wrong)
        assert not isinstance(caught.value, CredentialsHeld)
        assert "held" not in caught.value.message and "restore" not in caught.value.message


def test_the_key_of_the_environment_is_not_held(workspace):
    """It is the environment's to give and did not come out of the backup, although the
    backup has a record of it: the way in for the administrator who releases."""
    store = workspace.restored()
    auth = Auth(store, FAST)
    auth.bootstrap()
    assert auth.keys.authenticate(ADMIN_KEY).username == "admin"
    # The record of it is one of the backup, under the hold for every other purpose.
    record = store.get_by_unique("api_keys", auth.firstrun.admin_key_hash())
    assert restoreaccess.held(store, "api_keys", record.id) is None
    assert restoreaccess.held(store, "api_keys", workspace.key_id) is not None
    # Asked by a process whose environment gives no key, or another one, it is held.
    assert restoreaccess.held(store, "api_keys", record.id, exempt="") is not None
    assert restoreaccess.held(store, "api_keys", record.id, exempt="0" * 64) is not None


def test_a_server_started_with_another_key_holds_the_key_of_the_backup(workspace):
    """The key that was in the environment when the backup was made is a key of the
    backup for a server that is started with another one, or with none."""
    workspace.restored()
    other = "tgk_" + "fedcba9876543210" * 2
    for env in ({"TRAILGREP_SECRET_KEY": SECRET},
                {"TRAILGREP_SECRET_KEY": SECRET, "TRAILGREP_ADMIN_API_KEY": other}):
        store = workspace.opened(env=env)
        auth = Auth(store, FAST)
        auth.bootstrap()
        held(auth.keys.authenticate, ADMIN_KEY)
        if "TRAILGREP_ADMIN_API_KEY" in env:
            assert auth.keys.authenticate(other).username == "admin"


def test_a_key_made_after_the_restore_is_not_held_and_the_release_lets_the_rest_in(workspace):
    store = workspace.restored()
    auth = Auth(store, FAST)
    bo = auth.create_user("bo@example.com", PASSWORD, roles=["reader"])
    made, record = auth.keys.create(bo.id, "made-after")
    assert auth.keys.authenticate(made).username == "bo@example.com"
    assert auth.login("bo@example.com", PASSWORD)[1].username == "bo@example.com"
    # A key that is made for an account of the backup is a new key: it was given now.
    again, _ = auth.keys.create(workspace.ann, "given-again")
    assert auth.keys.authenticate(again).username == ANN
    held(auth.keys.authenticate, workspace.key)

    done = restoreaccess.acknowledge(store, {"id": "usr_1", "name": "root@example.com"})
    assert done["acknowledged"] is True
    # What was under the hold, without the key of the environment and what was made since.
    assert done["restore"]["released"] == {"api_keys": 1, "users": 2, "scim_tokens": 1,
                                           "sso_connections": 1}
    assert done["restore"]["held"] is False
    assert auth.keys.authenticate(workspace.key).username == ANN
    assert auth.keys.authenticate(made).username == "bo@example.com"


# ------------------------------------------------------------------ passwords, sessions


def test_the_right_password_of_a_held_account_starts_no_session(workspace):
    store = workspace.restored()
    auth = Auth(store, FAST)
    error = held(auth.login, ANN, PASSWORD, ip="198.51.100.7")
    assert error.message.startswith("This account is held. ")
    assert store.count("sessions") == 0
    recorded = failures(store, "auth.login")
    assert recorded == [{"username": ANN, "reason": REASON}]

    # A wrong password and a name nobody has are answered as before.
    for name, password in ((ANN, "not-her-password-77"), ("nobody@example.com", PASSWORD)):
        with pytest.raises(Unauthenticated) as caught:
            auth.login(name, password)
        assert not isinstance(caught.value, CredentialsHeld)
        assert "held" not in caught.value.message
    restoreaccess.acknowledge(store)
    assert auth.login(ANN, PASSWORD)[1].username == ANN


def test_no_session_is_started_for_a_held_account_and_none_is_honoured(workspace, monkeypatch):
    """However a sign-in got as far as starting a session, and for a session that is in
    the store (a restore ends those of the backup; one that a build from before the
    hold started on this store since is the case)."""
    store = workspace.restored()
    auth = Auth(store, FAST)
    held(auth.sessions.create, workspace.ann)
    assert store.count("sessions") == 0

    asked = sessions_module.restorehold.refusal
    monkeypatch.setattr(sessions_module.restorehold, "refusal", lambda *args, **kw: None)
    token, session = auth.sessions.create(workspace.ann)
    monkeypatch.setattr(sessions_module.restorehold, "refusal", asked)
    held(auth.sessions.authenticate, token)
    held(auth.authenticate, session_token=token)
    assert store.exists("sessions", session.id)          # it waits with the account
    restoreaccess.acknowledge(store)
    assert auth.sessions.authenticate(token).username == ANN


# ------------------------------------------------------------------------ single sign-on


def sign_in(sso, idp, name="okta"):
    url, state = sso.begin_login(name, REDIRECT)
    idp.authorize(url)
    return sso.finish_login({"state": state, "code": "good-code"})


def test_a_connection_of_the_backup_signs_nobody_in_and_makes_no_account(workspace, clock):
    """A connection that was deleted after the backup would admit, and create, whoever
    its provider names."""
    store = workspace.restored()
    auth, idp = Auth(store, FAST), FakeIdp(clock)
    sso = SingleSignOn(auth, idp)
    users = store.count("users")
    error = held(sign_in, sso, idp)
    assert error.message.startswith("This single sign-on connection is held. ")
    assert store.count("users") == users and store.count("sessions") == 0
    recorded = failures(store, "auth.sso")
    assert [item["reason"] for item in recorded] == [REASON]

    restoreaccess.acknowledge(store)
    result = sign_in(sso, idp)
    assert result.created is True and result.principal.username == "alice@example.com"


def test_a_connection_made_after_the_restore_signs_in_new_people_only(workspace, clock):
    """The connection is new and so is not held; an account of the backup that it would
    sign in is, and nothing is written on that account."""
    store = workspace.restored()
    auth, idp = Auth(store, FAST), FakeIdp(clock)
    sso = SingleSignOn(auth, idp)
    store.create("sso_connections", {
        "name": "after", "issuer": ISSUER, "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET, "default_roles": ["reader"],
        "link_local_users": True})
    assert sign_in(sso, idp, "after").created is True       # alice, who is new

    before = store.get("users", workspace.ann).body
    idp.claims = {"sub": "ann-at-the-provider", "email": ANN, "preferred_username": ANN}
    error = held(sign_in, sso, idp, "after")
    assert error.message.startswith("This account is held. ")
    assert store.get("users", workspace.ann).body == before     # no link, no role
    restoreaccess.acknowledge(store)
    assert sign_in(sso, idp, "after").principal.username == ANN


# ---------------------------------------------------------------------------------- SCIM


def test_a_scim_token_of_the_backup_provisions_nobody(workspace):
    """A token that was revoked after the backup would create accounts, and give them
    roles, on the word of whoever still has it."""
    store = workspace.restored()
    auth = Auth(store, FAST)
    scim = Scim(auth)
    users = store.count("users")
    status, body = scim.handle_scim("POST", "/Users", {}, {
        "schemas": [SCIM_USER], "userName": "eve@example.com", "active": True},
        "Bearer " + workspace.token)
    assert status == 401
    assert body["detail"].startswith("This SCIM token is held. ")
    assert "trailgrep admin acknowledge-restore" in body["detail"]
    assert scim.handle_scim("GET", "/Users", {}, None, workspace.token)[0] == 401
    assert store.count("users") == users
    recorded = failures(store, "auth.scim")
    assert recorded == [{"reason": REASON, "token_id": workspace.token_id}] * 2

    # A token nobody holds is told what it was told before.
    status, body = scim.handle_scim("GET", "/Users", {}, None, "pscim_" + "x" * 43)
    assert status == 401 and "held" not in body["detail"]
    # One that is made now works, and after the release so does the one of the backup.
    fresh, _ = scim.create_token("made-after")
    assert scim.handle_scim("GET", "/Users", {}, None, fresh)[0] == 200
    restoreaccess.acknowledge(store)
    assert scim.handle_scim("GET", "/Users", {}, None, workspace.token)[0] == 200


# ------------------------------------------------------------- when nothing is held


def test_nothing_is_held_when_the_operator_asked_for_the_backup_as_it_is(workspace, clock):
    store = workspace.restored(credentials_as_of_backup=True)
    assert workspace.access["mode"] == "as_of_backup" and workspace.access["held"] is False
    assert "held_upto" not in workspace.access
    auth, idp = Auth(store, FAST), FakeIdp(clock)
    assert restoreaccess.hold(store) is None
    assert auth.keys.authenticate(workspace.key).username == ANN
    assert auth.login(ANN, PASSWORD)[1].username == ANN
    assert sign_in(SingleSignOn(auth, idp), idp).created is True
    assert Scim(auth).handle_scim("GET", "/Users", {}, None, workspace.token)[0] == 200
    done = restoreaccess.acknowledge(store)
    assert done["acknowledged"] is True and "released" not in done["restore"]


def test_nothing_is_held_when_the_backup_was_compared_with_the_store_that_was_there(
        workspace):
    """Control: the restore over the store of the workspace, which carries over what was
    taken away, holds nothing and waits for nobody."""
    workspace.clock.advance(HOUR)
    access = engine.restore(workspace.backup, str(workspace.tmp_path / "live"), force=True,
                            now=workspace.clock())["access"]
    assert access["mode"] == "carried_over" and access["held"] is False
    assert access["unsettled"] is False
    store = workspace.opened("live")
    auth = Auth(store, FAST)
    assert restoreaccess.hold(store) is None and restoreaccess.waiting(store) is None
    assert auth.keys.authenticate(workspace.key).username == ANN
    assert auth.login(ANN, PASSWORD)[1].username == ANN


def test_a_store_that_was_never_restored_asks_nothing_of_a_hold(tmp_path, clock):
    """Control: no note, no hold; and a kind that no restore holds is a mistake of the
    caller, not a credential that is let in."""
    store = Store(str(tmp_path / "trailgrep.db"), clock=clock, env=ENV)
    try:
        auth = Auth(store, FAST)
        user = auth.create_user(ANN, PASSWORD, roles=["admin"])
        key, record = auth.keys.create(user.id, "ci")
        assert restoreaccess.hold(store) is None
        assert restoreaccess.held(store, "api_keys", record.id) is None
        assert auth.keys.authenticate(key).username == ANN
        with pytest.raises(ValueError):
            restoreaccess.held(store, "roles", "admin")
    finally:
        store.close()
