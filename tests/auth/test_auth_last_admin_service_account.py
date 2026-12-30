"""The last administrator is not removed through `/v1/service-accounts/{id}` either,
and the last person who can sign in is not removed at all.

`DELETE /v1/users/{id}` and `PATCH /v1/users/{id}` answer 409 `last_admin` for the only
administrator. The service account routes reach the same accounts: an install whose
owner has only the admin API key has a service account as its only administrator.
Deleting it, turning it off or taking its admin role there has to answer the same.

Nothing here is a race: every request is sent after the one before was answered.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import PASSWORD, Client
from server_testlib import SECRET_KEY

KEY = "tgk_" + "5c" * 16
ENV = {"TRAILGREP_SECRET_KEY": SECRET_KEY}
PEOPLE = {"name": "people", "permissions": ["users:read", "users:manage"]}


def start(tmp_path, clock, with_key=True):
    env = dict(ENV, TRAILGREP_ADMIN_API_KEY=KEY) if with_key else dict(ENV)
    return flow.make_app(tmp_path, clock=clock, env=env)


def code(response):
    return (response.status, flow.error_code(response))


@pytest.fixture
def key_only(tmp_path, clock):
    """An install whose owner has only the admin API key (`auth/firstrun.py`: "an
    install whose owner has only an API key"), and Mona, who may manage users."""
    app = start(tmp_path, clock)
    owner = Client(app, key=KEY)
    account = owner.get("/v1/me").json_body()["user"]["id"]
    assert owner.post("/v1/roles", PEOPLE).status == 201
    made = owner.post("/v1/users", {"username": "mona@example.com", "password": PASSWORD,
                                    "roles": ["people"]})
    assert made.status == 201, made.data()
    mona = Client(app)
    assert mona.login("mona@example.com").status == 200
    mona.user_id = made.json_body()["id"]
    yield app, owner, mona, account
    app.close()


def test_control_the_users_route_refuses_to_remove_the_last_administrator(key_only):
    app, owner, mona, account = key_only
    assert code(mona.delete("/v1/users/%s" % account)) == (409, "last_admin")
    assert code(mona.patch("/v1/users/%s" % account, {"active": False})) == (409, "last_admin")
    assert code(mona.patch("/v1/users/%s" % account, {"roles": []})) == (409, "last_admin")
    assert race.administrators(app) == ["admin"] and owner.get("/v1/me").status == 200


def delete_it(mona, account):
    return mona.delete("/v1/service-accounts/%s" % account)


def turn_it_off(mona, account):
    return mona.put("/v1/service-accounts/%s" % account, {"roles": ["admin"], "enabled": False})


def take_the_role(mona, account):
    return mona.put("/v1/service-accounts/%s" % account, {"roles": []})


@pytest.mark.parametrize("change", [delete_it, turn_it_off, take_the_role])
def test_the_service_account_route_does_not_remove_the_last_administrator(key_only, change):
    """What is lost: a user manager removes the only administrator of the workspace
    through `/v1/service-accounts/{id}` and is answered 200. Nobody who is left can
    give the admin role (the grant ceiling refuses them), and the owner's key is dead."""
    app, owner, mona, account = key_only

    answer = change(mona, account)

    left = race.administrators(app)
    regrant = mona.patch("/v1/users/%s" % mona.user_id, {"roles": ["admin"]}).status
    assert (code(answer), left) == ((409, "last_admin"), ["admin"]), (
        "%s through /v1/service-accounts/{id} answered %r where /v1/users/{id} answers "
        "409 last_admin: the administrators are now %r, the owner's key answers %d on "
        "GET /v1/users, and Mona giving herself the admin role answers %d"
        % (change.__name__, code(answer), left, owner.get("/v1/users").status, regrant))


def test_the_only_person_who_can_sign_in_is_not_deleted_or_disabled(app, admin):
    """After that nobody could sign in, and first-run setup would open again for
    whoever reaches the server, on a workspace that is in use. The other administrator
    here is a service account, so the check for an administrator lets the change by."""
    account = admin.post("/v1/service-accounts", {"name": "ops", "roles": ["admin"]})
    assert account.status == 201, account.data()
    issued = admin.post("/v1/service-accounts/%s/keys" % account.json_body()["id"],
                        {"name": "ops"})
    assert issued.status == 201, issued.data()
    ops = Client(app, key=issued.json_body()["key"])
    assert app.auth.setup_required() is False
    assert code(ops.delete("/v1/users/%s" % admin.user_id)) == (409, "last_admin")
    assert code(ops.patch("/v1/users/%s" % admin.user_id,
                          {"active": False})) == (409, "last_admin")
    assert app.auth.setup_required() is False and admin.get("/v1/me").status == 200
    # A second person who is no administrator does not let the first one go: a person
    # stays who can sign in and administer.
    flow.new_user(admin, "bea@example.com", "analyst")
    assert code(ops.delete("/v1/users/%s" % admin.user_id)) == (409, "last_admin")
    # With a second person who is an administrator, the first one can go.
    flow.new_user(admin, "cora@example.com", "admin")
    assert ops.delete("/v1/users/%s" % admin.user_id).status == 200
    assert app.auth.setup_required() is False
