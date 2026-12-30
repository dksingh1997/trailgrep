"""An account that nobody can act as is not "another administrator".

The check that keeps a last administrator counted every active account with the `admin`
role. The account that `TRAILGREP_ADMIN_API_KEY` made keeps the role after its key is
revoked (the production checklist says to revoke it), so from then on it was "another
administrator" for ever: the last person who is one could be deleted, by a key that may
only manage users, and with nobody left who can sign in first-run setup opened again.

What holds now: one rule says who counts (`FirstRun.can_act_as`), and the check of the
last administrator and first-run setup both ask it. A disabled account, a service
account without a key that works and a person with no password and no single sign-on
link count for neither. And a person stays: a service account with the role does not
stand in for the last person who is an administrator. Nothing here is a race: every
request is sent after the one before was answered.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import Client
from server_testlib import SECRET_KEY

KEY = "tgk_" + "5c" * 16
ENV = {"TRAILGREP_SECRET_KEY": SECRET_KEY}
PEOPLE = {"name": "people", "permissions": ["users:read", "users:manage"]}
LAST = (409, "last_admin")


def start(tmp_path, clock, with_key=True):
    env = dict(ENV, TRAILGREP_ADMIN_API_KEY=KEY) if with_key else dict(ENV)
    app = flow.make_app(tmp_path, clock=clock, env=env)
    app.clock = clock
    return app


def code(response):
    return (response.status, flow.error_code(response))


def service_key(admin, name, role, **key_fields):
    """A service account with one role and one key of its own. Returns the key."""
    account = admin.post("/v1/service-accounts", {"name": name, "roles": [role]})
    assert account.status == 201, account.data()
    issued = admin.post("/v1/service-accounts/%s/keys" % account.json_body()["id"],
                        dict({"name": name}, **key_fields))
    assert issued.status == 201, issued.data()
    return issued.json_body()["key"]


def setup_state(app):
    """(does the sign-in page say setup is required, what a setup sent from the machine
    itself is answered)."""
    local = Client(app, ip="127.0.0.1")
    required = local.get("/v1/auth/status").json_body()["setup_required"]
    return required, local.setup("eve@example.com").status


@pytest.fixture
def hardened(tmp_path, clock):
    """The production checklist, done: Olive is the named administrator, the bootstrap
    key is revoked and the server runs without the variable. `hr-sync` is a key that
    may only manage users. Yields (app, olive, olive's id, the hr-sync caller)."""
    app = start(tmp_path, clock)
    olive = Client(app)
    made = olive.setup("olive@example.com", bootstrap_key=KEY)
    assert made.status == 201, made.data()
    assert olive.post("/v1/roles", PEOPLE).status == 201
    sync_key = service_key(olive, "hr-sync", "people")
    bootstrap = [item for item in olive.get("/v1/api-keys").json_body()["items"]
                 if item["name"].startswith("bootstrap")]
    assert len(bootstrap) == 1
    assert olive.delete("/v1/api-keys/%s" % bootstrap[0]["id"]).status == 200
    app.close()
    app = start(tmp_path, clock, with_key=False)
    try:
        assert Client(app, key=KEY).get("/v1/me").status == 401      # the key is gone
        sync = Client(app, key=sync_key)
        assert race.permissions(sync) == {"users:read", "users:manage"}
        assert app.auth.setup_required() is False
        yield app, race.on(app, olive), made.json_body()["user"]["id"], sync
    finally:
        app.close()


def test_a_users_manage_key_does_not_delete_the_last_administrator_and_reopen_setup(
        hardened):
    """A key that holds `users:manage` and nothing else must not become every
    permission: the account of the revoked bootstrap key has the role and no key."""
    app, olive, olive_id, sync = hardened

    deleted = sync.delete("/v1/users/%s" % olive_id)

    required, claimed = setup_state(app)
    assert (code(deleted), required, claimed) == (LAST, False, 409), (
        "DELETE of the only administrator anybody can act as answered %r; the accounts "
        "with the admin role are %r; setup_required is %r and POST /v1/auth/setup from "
        "the machine answered %d" % (code(deleted), race.administrators(app), required,
                                     claimed))
    assert olive.get("/v1/users").status == 200


@pytest.mark.parametrize("change", [{"active": False}, {"status": "disabled"},
                                    {"roles": []}, {"roles": ["analyst"]}])
def test_the_last_administrator_is_not_disabled_or_demoted_beside_a_keyless_account(
        hardened, change):
    app, olive, olive_id, sync = hardened

    answer = sync.patch("/v1/users/%s" % olive_id, change)

    assert code(answer) == LAST, (change, code(answer))
    assert olive.get("/v1/users").status == 200
    assert setup_state(app) == (False, 409)


def test_a_person_with_the_role_and_no_way_to_sign_in_is_not_another_administrator(
        hardened):
    """An account that was created with the admin role and never got a password or a
    single sign-on link: nobody can sign in as it."""
    app, olive, olive_id, sync = hardened
    invited = olive.post("/v1/users", {"username": "ivy@example.com", "roles": ["admin"]})
    assert invited.status == 201, invited.data()

    assert code(sync.delete("/v1/users/%s" % olive_id)) == LAST
    assert setup_state(app) == (False, 409)


def test_a_disabled_administrator_is_not_another_administrator(hardened):
    app, olive, olive_id, sync = hardened
    anna = flow.new_user(olive, "anna@example.com", "admin")
    assert olive.patch("/v1/users/%s" % anna, {"active": False}).status == 200

    assert code(sync.delete("/v1/users/%s" % olive_id)) == LAST


def test_an_administrator_key_that_has_expired_is_not_another_administrator(hardened):
    """A service account with the admin role counts while one of its keys works, and
    not a moment longer."""
    app, olive, olive_id, sync = hardened
    ops = Client(app, key=service_key(olive, "ops", "admin", expires_in_days=1))
    assert ops.get("/v1/users").status == 200
    flow.tick(app, 2 * 86400)
    assert ops.get("/v1/users").status == 401

    assert code(sync.delete("/v1/users/%s" % olive_id)) == LAST
    assert setup_state(app) == (False, 409)


def test_control_with_another_administrator_who_can_sign_in_the_deletion_goes_through(
        hardened):
    app, olive, olive_id, sync = hardened
    flow.new_user(olive, "anna@example.com", "admin")

    assert sync.delete("/v1/users/%s" % olive_id).status == 200
    assert setup_state(app) == (False, 409)
    assert Client(app).login("anna@example.com").status == 200


@pytest.mark.parametrize("change", ["delete", {"active": False}, {"roles": []}])
def test_an_administrator_key_does_not_stand_in_for_the_last_person(tmp_path, clock,
                                                                    change):
    """A service account with the admin role and a key that works is an administrator,
    and still the last person who is one stays: a person must be left who can sign in
    and administer."""
    app = start(tmp_path, clock, with_key=False)
    try:
        olive = Client(app, ip="127.0.0.1")
        made = olive.setup("olive@example.com")
        assert made.status == 201, made.data()
        olive_id = made.json_body()["user"]["id"]
        assert olive.post("/v1/roles", PEOPLE).status == 201
        ops = Client(app, key=service_key(olive, "ops", "admin"))
        sync = Client(app, key=service_key(olive, "hr-sync", "people"))

        if change == "delete":
            answer = sync.delete("/v1/users/%s" % olive_id)
        else:
            answer = sync.patch("/v1/users/%s" % olive_id, change)

        required, claimed = setup_state(app)
        assert (code(answer), required, claimed) == (LAST, False, 409), (
            "beside an administrator key that works, %r of the last person who is an "
            "administrator answered %r; setup_required is %r and POST /v1/auth/setup "
            "from the machine answered %d" % (change, code(answer), required, claimed))
        assert olive.get("/v1/users").status == 200 and ops.get("/v1/users").status == 200
    finally:
        app.close()


def test_setup_stays_closed_while_an_administrator_key_works(tmp_path, clock):
    """An install whose owner has only the admin API key, started again without the
    variable. Nobody can sign in, and the workspace has an administrator: the first
    caller on the machine must not make themselves one. The key creates the people."""
    start(tmp_path, clock).close()
    app = start(tmp_path, clock, with_key=False)
    try:
        owner = Client(app, key=KEY)
        assert owner.get("/v1/me").status == 200

        assert setup_state(app) == (False, 409)

        made = owner.post("/v1/users", {"username": "olive@example.com",
                                        "password": flow.PASSWORD, "roles": ["admin"]})
        assert made.status == 201, made.data()
        assert Client(app).login("olive@example.com").status == 200
    finally:
        app.close()


def test_the_last_key_of_the_only_administrator_is_not_revoked(tmp_path, clock):
    """An install whose owner has only the admin API key. Revoking that key would leave
    the role on an account nobody can use; both routes that revoke a key refuse it, and
    allow it once the account has another key."""
    app = start(tmp_path, clock)
    try:
        owner = Client(app, key=KEY)
        account = owner.get("/v1/me").json_body()["user"]["id"]
        first = app.store.list_all("api_keys", {"user_id": account})[0].id

        assert code(owner.delete("/v1/api-keys/%s" % first)) == LAST
        assert code(owner.delete("/v1/service-accounts/%s/keys/%s" % (account, first))) == LAST
        assert owner.get("/v1/me").status == 200

        second = owner.post("/v1/service-accounts/%s/keys" % account, {"name": "second"})
        assert second.status == 201, second.data()
        again = Client(app, key=second.json_body()["key"])
        assert again.delete("/v1/api-keys/%s" % first).status == 200
        assert owner.get("/v1/me").status == 401
        left = app.store.list_all("api_keys", {"user_id": account})[0].id
        assert code(again.delete("/v1/service-accounts/%s/keys/%s" % (account, left))) == LAST
        assert again.get("/v1/users").status == 200
    finally:
        app.close()


def test_a_key_of_an_administrator_who_can_sign_in_is_revoked_as_before(hardened):
    """The key is not what makes a person an administrator, so it is not kept."""
    app, olive, olive_id, sync = hardened
    made = olive.post("/v1/api-keys", {"name": "laptop"})
    assert made.status == 201, made.data()
    assert olive.delete("/v1/api-keys/%s" % made.json_body()["id"]).status == 200


def test_the_built_in_admin_role_is_not_changed_or_deleted(hardened):
    """The other way to leave nobody who can administer: take the permissions out of
    the role itself."""
    app, olive, olive_id, sync = hardened
    changed = olive.put("/v1/roles/admin", {"name": "admin", "permissions": ["users:read"]})
    assert code(changed) == (409, "builtin_role")
    assert code(olive.delete("/v1/roles/admin")) == (409, "builtin_role")
    assert "users:manage" in race.permissions(olive)
