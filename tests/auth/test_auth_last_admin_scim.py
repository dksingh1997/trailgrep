"""The identity provider does not take the last administrator away through SCIM.

A workspace whose people all come from the identity provider has no local account: its
administrators sign in through single sign-on, and the provider deactivates, deletes and
changes them through SCIM. The API refuses the change that would leave no administrator
(409 `last_admin`); SCIM made it. With the last administrator gone nobody could
administer the workspace, and where the connection does not create accounts on first
sign-in, first-run setup opened again for whoever reached the server.

What holds now: every write through SCIM that would leave the workspace without an
administrator somebody can act as is undone and answered 409, whichever way the account
holds the role (given directly, a value of the SCIM `roles` attribute, a group, a role
from single sign-on) and whichever way it would lose it (deactivated, deleted, the
value or the group membership taken away, the group deleted). The rule is the one the
API asks, `FirstRun.keeping`.

The last tests send two such writes at the same moment, on two threads and through two
real server processes: one administrator is left.
"""

import json
import os

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import Client
from server_testlib import SECRET_KEY

PAGE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "docs", "site", "admin", "scim.md")
SAM, TIA = "sam@example.com", "tia@example.com"
VALUE = "it-admins"                 # what the provider sends in the SCIM `roles` attribute
KEY = "tgk_" + "5c" * 16
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
USERS, GROUPS = "/scim/v2/Users/%s", "/scim/v2/Groups/%s"


@pytest.fixture
def directory(app, admin, clock):
    """The provider: the connection does not create accounts on first sign-in (SCIM
    provisions them), and its group `admins` gives the `admin` role."""
    return flow.Directory(app, admin, clock, jit=False,
                          group_role_map={"admins": ["admin"]})


# --- how a provisioned user holds the admin role ----------------------------------------


def directly(app, admin, directory, *users):
    for user in users:
        assert admin.patch("/v1/users/%s" % user, {"roles": ["admin"]}).status == 200


def by_value(app, admin, directory, *users):
    """The setting `scim` maps the value the provider sends to the role."""
    assert admin.put("/v1/settings/scim",
                     {"value": {"role_map": {VALUE: "admin"}}}).status == 200


def by_group(app, admin, directory, *users):
    """A group the provider pushed, which an administrator gave the role."""
    directory.admins = directory.group("Admins", *users)
    app.store.patch("groups", directory.admins, {"roles": ["admin"]})


def by_sign_in(app, admin, directory, *users):
    """The provider says at sign-in that the user is in its group `admins`."""
    return ["admins"]


HOWS = [directly, by_value, by_group, by_sign_in]


@pytest.fixture
def workspace(app, admin, directory):
    """`workspace(how, *usernames)`: provision these users, make them administrators
    like `how`, sign them in through the provider and let the first one delete the
    local administrator. Returns their browsers; each has `user_id`."""
    def make(how, *usernames, **options):
        users = [directory.user(username, VALUE) for username in usernames]
        groups = how(app, admin, directory, *users) or []
        browsers = [directory.sign_in(username, groups=groups) for username in usernames]
        assert [browser.user_id for browser in browsers] == users
        if not options.get("keep_the_local_administrator"):
            assert browsers[0].delete("/v1/users/%s" % admin.user_id).status == 200
            assert race.usable(app) == sorted(usernames)
        return browsers
    return make


# --- the ways the provider takes an administrator away: (method, path, body) -------------


def deactivate(user_id, username):
    return ("PATCH", USERS % user_id, flow.scim_patch(
        {"op": "replace", "path": "active", "value": False}))


def deactivate_by_put(user_id, username):
    return ("PUT", USERS % user_id, {"schemas": [flow.SCIM_USER], "userName": username,
                                     "active": False, "roles": [{"value": VALUE}]})


def delete(user_id, username):
    return ("DELETE", USERS % user_id, None)


def take_the_value(user_id, username):
    return ("PATCH", USERS % user_id, flow.scim_patch(
        {"op": "replace", "path": "roles", "value": []}))


def take_the_value_by_put(user_id, username):
    return ("PUT", USERS % user_id, {"schemas": [flow.SCIM_USER], "userName": username,
                                     "active": True})


WAYS = [deactivate, deactivate_by_put, delete]


def setup_state(app):
    """(does the sign-in page say setup is required, what a setup sent from the machine
    itself is answered)."""
    local = Client(app, ip="127.0.0.1")
    required = local.get("/v1/auth/status").json_body()["setup_required"]
    return required, local.setup("eve@example.com").status


def kept(app, directory, sam, answer):
    """The write was refused, and Sam is the administrator he was."""
    assert answer.status == 409, (
        "the provider's request was answered %d: the accounts with the admin role that "
        "somebody can act as are now %r; (the sign-in page says setup is required, a "
        "setup sent from the machine itself is answered) = %r"
        % (answer.status, race.usable(app), setup_state(app)))
    body = answer.json_body()
    assert (body["schemas"], body["status"]) == ([ERROR], "409"), body
    assert "administrator" in body["detail"]
    assert race.usable(app) == [SAM]
    assert sam.get("/v1/users").status == 200          # his session was not ended
    shown = directory.scim("GET", "/Users/%s" % sam.user_id).json_body()
    assert shown["active"] is True and shown["roles"] == [{"value": VALUE}]
    assert setup_state(app) == (False, 409)


# --- the last administrator stays --------------------------------------------------------


@pytest.mark.parametrize("how", HOWS)
@pytest.mark.parametrize("way", WAYS)
def test_the_provider_does_not_remove_the_last_administrator(app, directory, workspace,
                                                             how, way):
    sam, = workspace(how, SAM)

    answer = directory.provider.send(*way(sam.user_id, SAM))

    kept(app, directory, sam, answer)


@pytest.mark.parametrize("way", [take_the_value, take_the_value_by_put])
def test_the_provider_does_not_take_the_value_that_makes_the_last_administrator(
        app, directory, workspace, way):
    sam, = workspace(by_value, SAM)

    answer = directory.provider.send(*way(sam.user_id, SAM))

    kept(app, directory, sam, answer)


def out_of_the_group(directory, sam):
    return ("PATCH", GROUPS % directory.admins, flow.scim_patch(
        {"op": "remove", "path": 'members[value eq "%s"]' % sam.user_id}))


def an_empty_group(directory, sam):
    return ("PUT", GROUPS % directory.admins, {"schemas": [flow.SCIM_GROUP],
                                               "displayName": "Admins", "members": []})


def no_group(directory, sam):
    return ("DELETE", GROUPS % directory.admins, None)


@pytest.mark.parametrize("way", [out_of_the_group, an_empty_group, no_group])
def test_the_provider_does_not_take_the_group_that_makes_the_last_administrator(
        app, directory, workspace, way):
    sam, = workspace(by_group, SAM)

    answer = directory.provider.send(*way(directory, sam))

    kept(app, directory, sam, answer)
    assert app.store.get("groups", directory.admins).body["members"] == [sam.user_id]


def test_the_refusal_is_in_the_audit_log_with_the_token_that_sent_it(app, directory,
                                                                     workspace):
    sam, = workspace(directly, SAM)

    assert directory.provider.send(*deactivate(sam.user_id, SAM)).status == 409

    refused = [event for event in flow.audit_events(app)
               if event["action"] == "access.denied" and event["actor"]["type"] == "scim"]
    assert len(refused) == 1, refused
    event = refused[0]
    assert (event["outcome"], event["actor"]["id"], event["actor"]["name"]) == (
        "denied", directory.token_id, "okta")
    assert event["resource"] == {"kind": "users", "id": sam.user_id}
    assert (event["detail"]["code"], event["detail"]["lost"], event["detail"]["request"]) \
        == ("last_admin", "administrator", "PATCH /scim/v2/Users/{id}")
    # and nothing of the write is: no deactivation, no ended session
    assert not [found for found in flow.audit_events(app)
                if found["actor"]["type"] == "scim"
                and found["action"] in ("user.update", "session.revoke")
                and (found.get("resource") or {}).get("id") == sam.user_id
                and found["id"] > min(item["id"] for item in refused) - 3]


def test_the_page_shows_the_refusal_the_provider_gets(app, directory, workspace):
    sam, = workspace(directly, SAM)

    answer = directory.provider.send(*delete(sam.user_id, SAM))

    with open(PAGE, encoding="utf-8") as handle:
        page = handle.read()
    assert json.dumps(answer.json_body()["detail"]) in page
    assert answer.content_type == "application/scim+json"


def test_a_person_stays_when_a_service_account_is_an_administrator_too(app, admin,
                                                                      directory, workspace):
    """A service account with the role does not stand in for the last person who is
    an administrator: the provider is refused as the API is."""
    account = admin.post("/v1/service-accounts", {"name": "ops", "roles": ["admin"]})
    assert account.status == 201, account.data()
    assert admin.post("/v1/service-accounts/%s/keys" % account.json_body()["id"],
                      {"name": "ops"}).status == 201
    sam, = workspace(directly, SAM, keep_the_local_administrator=True)
    assert sam.delete("/v1/users/%s" % admin.user_id).status == 200
    assert race.usable(app) == ["ops", SAM]

    answer = directory.provider.send(*deactivate(sam.user_id, SAM))

    assert answer.status == 409 and "person" in answer.json_body()["detail"], answer.data()
    assert race.usable(app) == ["ops", SAM] and sam.get("/v1/users").status == 200


def test_the_provider_does_not_remove_the_last_person_who_can_sign_in(tmp_path, clock):
    """Nobody administers this workspace any more: its administrator was a service
    account, and its key ran out. Sam, who is no administrator, can still sign in, so
    first-run setup is closed. Deprovisioning him would open it for whoever reaches
    the server first."""
    env = {"TRAILGREP_SECRET_KEY": SECRET_KEY}
    app = flow.make_app(tmp_path, clock=clock, env=dict(env, TRAILGREP_ADMIN_API_KEY=KEY))
    owner = Client(app, key=KEY)
    directory = flow.Directory(app, owner, clock, jit=False)
    sam = directory.user(SAM)
    account = owner.post("/v1/service-accounts", {"name": "ops", "roles": ["admin"]})
    issued = owner.post("/v1/service-accounts/%s/keys" % account.json_body()["id"],
                        {"name": "ops", "expires_in_days": 1})
    assert issued.status == 201, issued.data()
    bootstrap = owner.get("/v1/service-accounts/%s/keys" % owner.get("/v1/me").json_body()[
        "user"]["id"]).json_body()["items"][0]["id"]
    assert Client(app, key=issued.json_body()["key"]).delete(
        "/v1/api-keys/%s" % bootstrap).status == 200
    app.close()
    app = flow.make_app(tmp_path, clock=clock, env=env)     # started without the variable
    try:
        clock.advance(2 * 86400)
        assert race.usable(app) == [] and app.auth.setup_required() is False

        answer = Client(app, key=directory.token).send(*deactivate(sam, SAM))

        assert answer.status == 409, (answer.status, setup_state(app))
        assert "sign in" in answer.json_body()["detail"]
        assert setup_state(app) == (False, 409)
    finally:
        app.close()


# --- what the provider may still do ------------------------------------------------------


@pytest.mark.parametrize("how", HOWS)
@pytest.mark.parametrize("way", WAYS + [take_the_value])
def test_control_with_another_administrator_the_provider_is_obeyed(app, admin, directory,
                                                                   workspace, how, way):
    """The local administrator is still there, so Sam can go: deprovisioning works as
    it did."""
    sam, = workspace(how, SAM, keep_the_local_administrator=True)

    answer = directory.provider.send(*way(sam.user_id, SAM))

    assert answer.status in (200, 204), answer.data()
    if way is not take_the_value or how is by_value:
        assert race.usable(app) == [flow.ADMIN]
    assert admin.get("/v1/users").status == 200


def test_control_the_last_administrator_can_still_be_changed(app, directory, workspace):
    """A write that takes nothing away is not refused: a new display name, a role
    value more."""
    sam, = workspace(directly, SAM)

    renamed = directory.provider.send("PATCH", USERS % sam.user_id, flow.scim_patch(
        {"op": "replace", "path": "displayName", "value": "Samuel"}))
    more = directory.provider.send("PATCH", USERS % sam.user_id, flow.scim_patch(
        {"op": "replace", "path": "roles", "value": [{"value": VALUE}, {"value": "soc"}]}))

    assert (renamed.status, more.status) == (200, 200), (renamed.data(), more.data())
    assert app.store.get("users", sam.user_id).body["display_name"] == "Samuel"
    assert race.usable(app) == [SAM]


def test_control_someone_who_is_no_administrator_goes_without_a_look_at_everyone(
        app, admin, directory, workspace, monkeypatch):
    """Deprovisioning is what SCIM is for, and a directory has many users: the other
    accounts are read only when the one that is written was an administrator."""
    sam, = workspace(directly, SAM)
    tia = directory.user(TIA)
    looks = []
    real = app.auth.firstrun.administrators
    monkeypatch.setattr(app.auth.firstrun, "administrators",
                        lambda *args, **kwargs: looks.append(1) or real(*args, **kwargs))

    for way in (deactivate, deactivate_by_put, delete):
        answer = directory.provider.send(*way(tia, TIA))
        assert answer.status in (200, 204), answer.data()

    assert looks == [] and race.usable(app) == [SAM]


def test_with_the_admin_key_configured_the_provider_may_remove_the_last_person(
        tmp_path, clock):
    """`TRAILGREP_ADMIN_API_KEY` is the way back in: its holder administers the
    workspace, and setup asks for the key. So the last person may go, as through the
    API. Once the key of that account is revoked, the last administrator may not."""
    app = flow.make_app(tmp_path, clock=clock, env={
        "TRAILGREP_SECRET_KEY": SECRET_KEY, "TRAILGREP_ADMIN_API_KEY": KEY})
    try:
        owner = Client(app, key=KEY)
        owner.user_id = owner.get("/v1/me").json_body()["user"]["id"]
        directory = flow.Directory(app, owner, clock, jit=False)
        sam, tia = directory.user(SAM), directory.user(TIA)
        directly(app, owner, directory, sam, tia)
        assert race.usable(app) == ["admin", SAM, TIA]

        assert directory.provider.send(*deactivate(sam, SAM)).status == 200
        assert race.usable(app) == ["admin", TIA]

        bootstrap = owner.get("/v1/service-accounts/%s/keys" % owner.user_id).json_body()
        browser = directory.sign_in(TIA)
        assert browser.delete("/v1/api-keys/%s" % bootstrap["items"][0]["id"]).status == 200
        assert race.usable(app) == [TIA]
        refused = directory.provider.send(*deactivate(tia, TIA))
        assert refused.status == 409 and race.usable(app) == [TIA], refused.data()
    finally:
        app.close()


# --- two writes at the same moment -------------------------------------------------------


AT_ONCE = [deactivate, delete, take_the_value]


def refused_and_done(answers):
    statuses = sorted(answer.status for answer in answers.values())
    assert statuses in ([200, 409], [204, 409]), statuses


def one_of_two_is_left(app):
    left = race.usable(app)
    assert len(left) == 1 and left[0] in (SAM, TIA), left
    assert app.auth.setup_required() is False
    return left[0]


@pytest.mark.parametrize("one", AT_ONCE)
@pytest.mark.parametrize("two", AT_ONCE)
def test_the_provider_takes_both_administrators_away_at_once(app, directory, workspace,
                                                             one, two, monkeypatch):
    """Both hold the role through the value the provider sends. Each request is let in
    and stands at the door of its store transaction before either takes the lock."""
    sam, tia = workspace(by_value, SAM, TIA)

    answers = race.at_once(app, monkeypatch, "handle_scim",
                           (directory.provider, one(sam.user_id, SAM)),
                           (Client(app, key=directory.token), two(tia.user_id, TIA)))

    refused_and_done(answers)
    left = one_of_two_is_left(app)
    assert answers["second" if left == SAM else "first"].status in (200, 204)


@pytest.mark.parametrize("gone", [out_of_the_group, no_group])
def test_the_group_and_its_other_member_go_at_once(app, directory, workspace, gone,
                                                   monkeypatch):
    """Sam holds the role through the group, Tia was given it directly: the provider
    takes Sam out of the group (or deletes it) and deactivates Tia."""
    sam, tia = workspace(by_group, SAM, TIA, keep_the_local_administrator=True)
    app.store.patch("groups", directory.admins, {"members": [sam.user_id]})
    assert sam.patch("/v1/users/%s" % tia.user_id, {"roles": ["admin"]}).status == 200
    assert sam.delete("/v1/users/%s" % app.store.get_by_unique("users", flow.ADMIN).id) \
        .status == 200
    assert race.usable(app) == [SAM, TIA]

    answers = race.at_once(app, monkeypatch, "handle_scim",
                           (directory.provider, gone(directory, sam)),
                           (Client(app, key=directory.token), deactivate(tia.user_id, TIA)))

    refused_and_done(answers)
    one_of_two_is_left(app)


@pytest.fixture
def people(admin, member):
    """Mona may manage users and is not an administrator."""
    made = admin.post("/v1/roles", {"name": "people",
                                    "permissions": ["users:read", "users:manage"]})
    assert made.status == 201, made.data()
    return member("mona@example.com", "people")


@pytest.mark.parametrize("through_scim", AT_ONCE)
@pytest.mark.parametrize("through_the_api", [
    lambda user: ("PATCH", "/v1/users/%s" % user, {"active": False}),
    lambda user: ("DELETE", "/v1/users/%s" % user, None)], ids=["disable", "delete"])
def test_the_provider_and_the_api_take_one_each_at_once(app, directory, workspace, people,
                                                       through_scim, through_the_api,
                                                       monkeypatch):
    sam, tia = workspace(by_value, SAM, TIA)

    answers = race.at_once(app, monkeypatch, ("handle_scim", "update_user", "delete_user"),
                           (directory.provider, through_scim(sam.user_id, SAM)),
                           (people, through_the_api(tia.user_id)))

    refused_and_done(answers)
    left = one_of_two_is_left(app)
    if left == SAM:
        assert race.code(answers["first"]) == (409, None)       # the provider was refused
    else:
        assert race.code(answers["second"]) == (409, "last_admin")


@pytest.mark.parametrize("through_scim", AT_ONCE)
def test_the_provider_decides_on_what_the_api_left(app, directory, workspace, people,
                                                  through_scim, monkeypatch):
    """The order is forced here: Mona's request is answered in full right before the
    provider's takes the write lock. The provider's look comes after it."""
    sam, tia = workspace(by_value, SAM, TIA)
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        api=people.patch("/v1/users/%s" % tia.user_id, {"active": False})))

    answer = directory.provider.send(*through_scim(sam.user_id, SAM))

    assert gap["ran"] and answers["api"].status == 200, answers["api"].data()
    kept(app, directory, sam, answer)


def test_the_api_decides_on_what_the_provider_left(app, directory, workspace, people,
                                                  monkeypatch):
    sam, tia = workspace(by_value, SAM, TIA)
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        scim=directory.provider.send(*take_the_value(sam.user_id, SAM))))

    answer = people.patch("/v1/users/%s" % tia.user_id, {"active": False})

    assert gap["ran"] and answers["scim"].status == 200, answers["scim"].data()
    assert race.code(answer) == (409, "last_admin") and race.usable(app) == [TIA]


@pytest.mark.parametrize("one,two", [(take_the_value, take_the_value),
                                     (deactivate, delete)])
def test_two_processes_the_provider_takes_both_away(app, directory, workspace, one, two,
                                                    tmp_path):
    """The provider's two requests reach two server processes on one data directory."""
    sam, tia = workspace(by_value, SAM, TIA)

    answers = race.in_two_processes(app, tmp_path, "handle_scim",
                                    (directory.provider, one(sam.user_id, SAM)),
                                    (directory.provider, two(tia.user_id, TIA)))

    refused_and_done(answers)
    one_of_two_is_left(app)


def test_two_processes_the_provider_and_the_api_take_one_each(app, directory, workspace,
                                                             people, tmp_path):
    sam, tia = workspace(by_value, SAM, TIA)

    answers = race.in_two_processes(
        app, tmp_path, ("handle_scim", "update_user"),
        (directory.provider, take_the_value(sam.user_id, SAM)),
        (people, ("PATCH", "/v1/users/%s" % tia.user_id, {"active": False})))

    refused_and_done(answers)
    one_of_two_is_left(app)
