"""Single sign-on does not take the last administrator away.

Roles from single sign-on are worked out again at every sign-in, a role mapping can be
changed at any time, and a connection can be turned off or deleted. Each of them took
the `admin` role, or the way in, from an administrator without asking whether another
one was left:

- the provider took the last administrator out of its group, and their next sign-in
  wrote the roles without `admin`;
- the role mapping of SCIM (the setting `scim`) was changed or deleted, and whoever
  held `admin` through a mapped value lost it at once;
- the connection the last administrator signs in through was turned off or deleted.
  Where it was the only way in, first-run setup opened again for whoever reached the
  server.

What holds now, by the rule the API asks (`FirstRun.loss`, `FirstRun.keeping`): the
sign-in goes through and the last administrator keeps the role until somebody else
holds it; the change of the mapping or of the connection answers 409 `last_admin`.
And a role that a mapping gives is not confused with the roles given by hand: taking
`admin` out of the direct roles of someone who still holds it through a mapping is
not refused, because nothing is lost.

The last tests send two of these at the same moment, on two threads and through two
real server processes: one administrator is left.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import ADMIN, Client
from server_testlib import SECRET_KEY

SAM, TIA = "sam@example.com", "tia@example.com"
VALUE = "it-admins"                 # what the provider sends in the SCIM `roles` attribute
KEY = "tgk_" + "5c" * 16
LAST = (409, "last_admin")
MAPS = {"group_role_map": {"admins": ["admin"]},
        "role_mappings": [{"claim": "department", "value": "it", "roles": ["admin"]}]}


@pytest.fixture
def directory(app, admin, clock):
    """The provider: accounts are created on first sign-in. Its group `admins` and its
    department `it` give the `admin` role."""
    return flow.Directory(app, admin, clock, **MAPS)


@pytest.fixture
def provisioned(app, admin, clock):
    """The provider where SCIM creates the accounts and a sign-in creates none."""
    return flow.Directory(app, admin, clock, jit=False, **MAPS)


@pytest.fixture
def people(admin, member):
    """Mona may manage users and change settings, and is not an administrator."""
    made = admin.post("/v1/roles", {"name": "people", "permissions": [
        "users:read", "users:manage", "settings:read", "settings:write"]})
    assert made.status == 201, made.data()
    return member("mona@example.com", "people")


def without_the_local_administrator(app, admin, browser, *left):
    assert browser.delete("/v1/users/%s" % admin.user_id).status == 200
    assert race.usable(app) == sorted(left)


def setup_state(app):
    """(does the sign-in page say setup is required, what a setup sent from the machine
    itself is answered)."""
    local = Client(app, ip="127.0.0.1")
    required = local.get("/v1/auth/status").json_body()["setup_required"]
    return required, local.setup("eve@example.com").status


def sign_ins(app, user_id):
    """The audit events of this user's sign-ins through the provider, oldest first."""
    return [event["detail"] for event in flow.audit_events(app)
            if event["action"] == "auth.login" and event["detail"].get("via") == "sso"
            and (event.get("resource") or {}).get("id") == user_id]


# --- a sign-in ---------------------------------------------------------------------------


def left_the_group(directory, sam):
    return {"groups": []}


def moved_to_another_department(directory, sam):
    return {"groups": [], "department": "sales"}


def the_mapping_was_emptied(directory, sam):
    """An administrator took the group out of the connection's role map. That changes
    nothing by itself: the roles are worked out at the next sign-in."""
    changed = sam.put("/v1/sso-connections/%s" % directory.connection["id"],
                      dict(directory.settings, group_role_map={}, role_mappings=[]))
    assert changed.status == 200, changed.data()
    return {"groups": ["admins"], "department": "it"}


LOSSES = [left_the_group, moved_to_another_department, the_mapping_was_emptied]


@pytest.mark.parametrize("loss", LOSSES)
def test_a_sign_in_does_not_take_the_role_from_the_last_administrator(app, admin, directory,
                                                                     loss):
    sam = directory.sign_in(SAM, groups=["admins"], department="it")
    without_the_local_administrator(app, admin, sam, SAM)

    again = directory.sign_in(SAM, **loss(directory, sam))

    assert race.usable(app) == [SAM], (
        "the sign-in wrote the roles %r for the only administrator: nobody holds the "
        "admin role now" % (app.store.get("users", sam.user_id).body.get("sso_roles"),))
    assert again.get("/v1/users").status == 200 and sam.get("/v1/users").status == 200
    assert app.store.get("users", sam.user_id).body["sso_roles"] == ["admin"]
    last = sign_ins(app, sam.user_id)[-1]
    assert (last["roles"], last["kept_roles"]) == (["admin"], ["admin"])


def test_the_role_goes_at_the_first_sign_in_after_somebody_else_holds_it(app, admin,
                                                                        directory):
    sam = directory.sign_in(SAM, groups=["admins"])
    without_the_local_administrator(app, admin, sam, SAM)
    kept = directory.sign_in(SAM, groups=[])
    assert race.usable(app) == [SAM]

    tia = directory.sign_in(TIA, groups=["admins"])
    gone = directory.sign_in(SAM, groups=[])

    assert race.usable(app) == [TIA]
    assert (kept.get("/v1/users").status, gone.get("/v1/users").status) == (403, 403)
    assert tia.get("/v1/users").status == 200
    assert app.store.get("users", sam.user_id).body["sso_roles"] == []
    assert "kept_roles" not in sign_ins(app, sam.user_id)[-1]


def test_other_roles_of_the_last_administrator_follow_the_provider(app, admin, directory):
    """Only `admin` is kept. What else the mapping gave goes with the mapping."""
    changed = admin.put("/v1/sso-connections/%s" % directory.connection["id"], dict(
        directory.settings, group_role_map={"admins": ["admin"], "soc": ["analyst"]}))
    assert changed.status == 200, changed.data()
    sam = directory.sign_in(SAM, groups=["admins", "soc"])
    without_the_local_administrator(app, admin, sam, SAM)
    assert app.store.get("users", sam.user_id).body["sso_roles"] == ["admin", "analyst"]

    directory.sign_in(SAM, groups=[])

    assert app.store.get("users", sam.user_id).body["sso_roles"] == ["admin"]


def test_a_sign_in_keeps_the_last_person_beside_a_service_account(app, admin, directory):
    """A service account with the role does not stand in for the last person who is an
    administrator, at a sign-in as little as through the API."""
    account = admin.post("/v1/service-accounts", {"name": "ops", "roles": ["admin"]})
    assert account.status == 201, account.data()
    assert admin.post("/v1/service-accounts/%s/keys" % account.json_body()["id"],
                      {"name": "ops"}).status == 201
    sam = directory.sign_in(SAM, groups=["admins"])
    without_the_local_administrator(app, admin, sam, "ops", SAM)

    directory.sign_in(SAM, groups=[])

    assert race.usable(app) == ["ops", SAM]


def test_with_the_admin_key_configured_a_sign_in_may_take_the_role(tmp_path, clock):
    """`TRAILGREP_ADMIN_API_KEY` is the way back in: its holder administers the
    workspace. The last person may lose the role there, as through the API."""
    app = flow.make_app(tmp_path, clock=clock, env={
        "TRAILGREP_SECRET_KEY": SECRET_KEY, "TRAILGREP_ADMIN_API_KEY": KEY})
    try:
        directory = flow.Directory(app, Client(app, key=KEY), clock, **MAPS)
        directory.sign_in(SAM, groups=["admins"])
        assert race.usable(app) == ["admin", SAM]

        directory.sign_in(SAM, groups=[])

        assert race.usable(app) == ["admin"]
    finally:
        app.close()


def test_a_sign_in_of_someone_who_is_no_administrator_looks_at_nobody_else(
        app, admin, directory, monkeypatch):
    directory.sign_in(TIA, groups=["soc"])
    looks = []
    real = app.auth.firstrun.administrators
    monkeypatch.setattr(app.auth.firstrun, "administrators",
                        lambda *args, **kwargs: looks.append(1) or real(*args, **kwargs))

    directory.sign_in(TIA, groups=[])
    directory.sign_in(SAM, groups=["admins"])       # a first sign-in, and one that gives

    assert looks == []


# --- the role mapping of SCIM ------------------------------------------------------------


@pytest.fixture
def by_value(app, admin, provisioned):
    """Sam holds `admin` through the value the provider sends and the setting `scim`,
    and is the only administrator. Yields his browser."""
    provisioned.user(SAM, VALUE)
    assert admin.put("/v1/settings/scim",
                     {"value": {"role_map": {VALUE: "admin"}}}).status == 200
    sam = provisioned.sign_in(SAM)
    without_the_local_administrator(app, admin, sam, SAM)
    return sam


@pytest.mark.parametrize("change", [
    lambda sam: sam.put("/v1/settings/scim", {"value": {"role_map": {}}}),
    lambda sam: sam.put("/v1/settings/scim", {"value": {"role_map": {VALUE: "analyst"}}}),
    lambda sam: sam.put("/v1/settings/scim", {"value": {}}),
    lambda sam: sam.delete("/v1/settings/scim")],
    ids=["emptied", "another-role", "no-map", "deleted"])
def test_the_role_mapping_of_the_last_administrator_is_not_taken_away(app, by_value,
                                                                     change):
    answer = change(by_value)

    assert race.code(answer) == LAST, (
        "the change of the setting `scim` answered %r: the accounts with the admin role "
        "that somebody can act as are now %r" % (race.code(answer), race.usable(app)))
    assert race.usable(app) == [SAM] and by_value.get("/v1/users").status == 200
    assert app.store.get_setting("scim", None) == {"role_map": {VALUE: "admin"}}


def test_control_a_mapping_that_keeps_the_administrator_is_stored(app, by_value):
    more = by_value.put("/v1/settings/scim",
                        {"value": {"role_map": {VALUE: "admin", "soc": "analyst"}}})
    other = by_value.put("/v1/settings/workspace", {"value": {"name": "Blue team"}})

    assert (more.status, other.status) == (200, 200), (more.data(), other.data())
    assert race.usable(app) == [SAM]


def test_control_with_another_administrator_the_mapping_can_go(app, admin, provisioned):
    provisioned.user(SAM, VALUE)
    assert admin.put("/v1/settings/scim",
                     {"value": {"role_map": {VALUE: "admin"}}}).status == 200
    assert race.usable(app) == [ADMIN, SAM]

    assert admin.delete("/v1/settings/scim").status == 200

    assert race.usable(app) == [ADMIN]


# --- the connection ----------------------------------------------------------------------


@pytest.fixture
def through_okta(app, admin, provisioned):
    """Sam was provisioned, was given `admin` by hand, signs in through the connection
    and is the only administrator: nobody has a password."""
    sam_id = provisioned.user(SAM)
    assert admin.patch("/v1/users/%s" % sam_id, {"roles": ["admin"]}).status == 200
    sam = provisioned.sign_in(SAM)
    without_the_local_administrator(app, admin, sam, SAM)
    return sam


def turn_off(directory, client):
    return client.put("/v1/sso-connections/%s" % directory.connection["id"],
                      dict(directory.settings, enabled=False))


def delete(directory, client):
    return client.delete("/v1/sso-connections/%s" % directory.connection["id"])


def another_provider(directory, client):
    return client.put("/v1/sso-connections/%s" % directory.connection["id"],
                      dict(directory.settings, issuer="https://login.example.net"))


@pytest.mark.parametrize("change", [turn_off, delete, another_provider])
def test_the_connection_of_the_last_administrator_is_not_taken_away(app, provisioned,
                                                                   through_okta, change):
    answer = change(provisioned, through_okta)

    assert race.code(answer) == LAST, (
        "%s answered %r: the accounts with the admin role that somebody can act as are "
        "now %r; (the sign-in page says setup is required, a setup sent from the "
        "machine itself is answered) = %r"
        % (change.__name__, race.code(answer), race.usable(app), setup_state(app)))
    assert race.usable(app) == [SAM] and through_okta.get("/v1/users").status == 200
    assert setup_state(app) == (False, 409)
    assert provisioned.sign_in(SAM).get("/v1/users").status == 200     # and still gets in


@pytest.mark.parametrize("change", [turn_off, delete])
def test_another_connection_does_not_stand_in_for_the_one_they_are_linked_to(
        app, provisioned, through_okta, change):
    """Sam is linked to the provider behind `okta`. A second connection to another
    provider would not let him in, so it is not a reason to let the first one go."""
    made = through_okta.post("/v1/sso-connections", dict(
        provisioned.settings, name="entra", issuer="https://login.example.net"))
    assert made.status == 201, made.data()

    answer = change(provisioned, through_okta)

    assert race.code(answer) == LAST, race.code(answer)
    assert provisioned.sign_in(SAM).get("/v1/users").status == 200


def test_control_a_change_that_leaves_the_way_in_is_stored(app, provisioned, through_okta):
    changed = through_okta.put(
        "/v1/sso-connections/%s" % provisioned.connection["id"],
        dict(provisioned.settings, default_roles=["reader"], group_role_map={}))

    assert changed.status == 200, changed.data()
    assert race.usable(app) == [SAM]


@pytest.mark.parametrize("change", [turn_off, delete, another_provider])
def test_control_with_an_administrator_who_has_a_password_the_connection_can_go(
        app, admin, provisioned, change):
    sam_id = provisioned.user(SAM)
    assert admin.patch("/v1/users/%s" % sam_id, {"roles": ["admin"]}).status == 200
    provisioned.sign_in(SAM)
    assert race.usable(app) == [ADMIN, SAM]

    assert change(provisioned, admin).status == 200

    assert race.usable(app) == [ADMIN] and setup_state(app) == (False, 409)


# --- what is changed by hand -------------------------------------------------------------


def through_the_group(app, admin, directory):
    return directory.sign_in(SAM, groups=["admins"])


def through_the_value(app, admin, directory):
    directory.user(SAM, VALUE)
    assert admin.put("/v1/settings/scim",
                     {"value": {"role_map": {VALUE: "admin"}}}).status == 200
    return directory.sign_in(SAM)


def through_a_pushed_group(app, admin, directory):
    group = directory.group("Admins", directory.user(SAM))
    app.store.patch("groups", group, {"roles": ["admin"]})
    return directory.sign_in(SAM)


@pytest.mark.parametrize("held", [through_the_group, through_the_value,
                                  through_a_pushed_group])
@pytest.mark.parametrize("roles", [[], ["analyst"]])
def test_the_direct_roles_of_someone_a_mapping_makes_administrator_can_be_changed(
        app, admin, directory, people, held, roles):
    """Sam is the only administrator and holds the role through a mapping. Changing
    the roles he was given by hand takes nothing from him, so it is not refused."""
    sam = held(app, admin, directory)
    assert admin.patch("/v1/users/%s" % sam.user_id, {"roles": ["admin"]}).status == 200
    without_the_local_administrator(app, admin, sam, SAM)

    changed = sam.patch("/v1/users/%s" % sam.user_id, {"roles": roles})

    assert changed.status == 200, (
        "taking `admin` out of the direct roles of someone who holds it through a "
        "mapping answered %r" % (race.code(changed),))
    assert app.store.get("users", sam.user_id).body["roles"] == roles
    assert race.usable(app) == [SAM] and sam.get("/v1/users").status == 200
    again = people.patch("/v1/users/%s" % sam.user_id, {"roles": []})
    assert again.status == 200 and race.usable(app) == [SAM]


def test_control_the_role_given_by_hand_is_still_kept_for_the_last_administrator(
        app, admin, directory, people):
    """Sam's mapping gives nothing: the role he has is the one given by hand."""
    sam = directory.sign_in(SAM, groups=[])
    assert admin.patch("/v1/users/%s" % sam.user_id, {"roles": ["admin"]}).status == 200
    without_the_local_administrator(app, admin, sam, SAM)

    assert race.code(people.patch("/v1/users/%s" % sam.user_id, {"roles": []})) == LAST
    assert race.usable(app) == [SAM]


# --- two at the same moment --------------------------------------------------------------


def both_signed_in(answers):
    for answer in answers.values():
        location = answer.location if isinstance(answer, race.Answer) \
            else flow.header(answer, "location")
        assert answer.status == 302 and "error=" not in location, location


def one_of_two_is_left(app, among=(SAM, TIA)):
    left = race.usable(app)
    assert len(left) == 1 and left[0] in among, left
    assert app.auth.setup_required() is False
    return left[0]


@pytest.fixture
def two_from_the_group(app, admin, directory):
    """Sam and Tia hold `admin` through the provider's group and are the only
    administrators. The provider has taken both out of the group."""
    sam = directory.sign_in(SAM, groups=["admins"])
    directory.sign_in(TIA, groups=["admins"])
    without_the_local_administrator(app, admin, sam, SAM, TIA)
    return directory.begin(SAM, groups=[]), directory.begin(TIA, groups=[])


def test_two_administrators_who_left_the_group_sign_in_at_once(app, two_from_the_group,
                                                              monkeypatch):
    """Each sign-in stands at the door of the transaction that writes its roles before
    either has the lock. Both get in, and one of them is still an administrator."""
    (sam, sam_back, _), (tia, tia_back, _) = two_from_the_group

    answers = race.at_once(app, monkeypatch, "_provision",
                           (sam, ("GET", sam_back, None)), (tia, ("GET", tia_back, None)))

    both_signed_in(answers)
    left = one_of_two_is_left(app)
    assert (sam if left == SAM else tia).get("/v1/users").status == 200
    assert (tia if left == SAM else sam).get("/v1/users").status == 403


def test_two_processes_two_administrators_who_left_the_group_sign_in(
        app, two_from_the_group, tmp_path):
    (sam, sam_back, sam_idp), (tia, tia_back, tia_idp) = two_from_the_group

    answers = race.in_two_processes(app, tmp_path, "_provision",
                                    (sam, ("GET", sam_back, None), sam_idp),
                                    (tia, ("GET", tia_back, None), tia_idp))

    both_signed_in(answers)
    one_of_two_is_left(app)


@pytest.fixture
def one_from_the_group(app, admin, directory, people):
    """Sam holds `admin` through the provider's group and has left it; Tia was given
    the role by hand. They are the only administrators."""
    sam = directory.sign_in(SAM, groups=["admins"])
    tia = directory.sign_in(TIA, groups=[])
    assert admin.patch("/v1/users/%s" % tia.user_id, {"roles": ["admin"]}).status == 200
    without_the_local_administrator(app, admin, sam, SAM, TIA)
    return directory.begin(SAM, groups=[]), tia


def disable(user_id):
    return ("PATCH", "/v1/users/%s" % user_id, {"active": False})


def test_a_sign_in_and_the_api_take_one_each_at_once(app, one_from_the_group, people,
                                                    monkeypatch):
    (sam, back, _), tia = one_from_the_group

    answers = race.at_once(app, monkeypatch, ("_provision", "update_user"),
                           (sam, ("GET", back, None)), (people, disable(tia.user_id)))

    both_signed_in({"first": answers["first"]})
    left = one_of_two_is_left(app)
    assert race.code(answers["second"]) == ((200, None) if left == SAM else LAST)


def test_a_sign_in_decides_on_what_the_api_left(app, one_from_the_group, people,
                                                monkeypatch):
    """The order is forced: Mona's request is answered in full right before the
    sign-in takes the write lock."""
    (sam, back, _), tia = one_from_the_group
    answers = {}
    gap = race.inside(monkeypatch, app.sso, "_provision", lambda: answers.update(
        api=people.send(*disable(tia.user_id))))

    both_signed_in({"first": sam.get(back)})

    assert gap["ran"] and answers["api"].status == 200, answers["api"].data()
    assert race.usable(app) == [SAM] and sam.get("/v1/users").status == 200


def test_the_api_decides_on_what_a_sign_in_left(app, one_from_the_group, people,
                                                monkeypatch):
    (sam, back, _), tia = one_from_the_group
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(got=sam.get(back)))

    refused = people.send(*disable(tia.user_id))

    assert gap["ran"]
    both_signed_in({"first": answers["got"]})
    assert race.code(refused) == LAST and race.usable(app) == [TIA]


def test_two_processes_a_sign_in_and_the_api_take_one_each(app, one_from_the_group,
                                                          people, tmp_path):
    (sam, back, held), tia = one_from_the_group

    answers = race.in_two_processes(app, tmp_path, ("_provision", "update_user"),
                                    (sam, ("GET", back, None), held),
                                    (people, disable(tia.user_id)))

    both_signed_in({"first": answers["first"]})
    left = one_of_two_is_left(app)
    assert race.code(answers["second"]) == ((200, None) if left == SAM else LAST)


@pytest.fixture
def value_and_hand(app, admin, provisioned, people):
    """Sam holds `admin` through the SCIM value and the setting `scim`; Tia was given
    it by hand. They are the only administrators."""
    provisioned.user(SAM, VALUE)
    tia_id = provisioned.user(TIA)
    assert admin.put("/v1/settings/scim",
                     {"value": {"role_map": {VALUE: "admin"}}}).status == 200
    assert admin.patch("/v1/users/%s" % tia_id, {"roles": ["admin"]}).status == 200
    sam, tia = provisioned.sign_in(SAM), provisioned.sign_in(TIA)
    without_the_local_administrator(app, admin, sam, SAM, TIA)
    return sam, tia


NO_MAP = ("PUT", "/v1/settings/scim", {"value": {"role_map": {}}})
ROUTES = ("keeping_admins", "update_user")


def test_the_mapping_and_the_other_administrator_go_at_once(app, value_and_hand, people,
                                                           monkeypatch):
    sam, tia = value_and_hand

    answers = race.at_once(app, monkeypatch, ROUTES, (people, NO_MAP),
                           (race.on(app, people), disable(tia.user_id)))

    assert race.outcome(answers) == [(200, None), LAST], race.outcome(answers)
    left = one_of_two_is_left(app)
    # Sam is left when the mapping stayed, Tia when she was not disabled.
    assert race.code(answers["first" if left == SAM else "second"]) == LAST


def test_the_mapping_change_decides_on_what_the_api_left(app, value_and_hand, people,
                                                        monkeypatch):
    sam, tia = value_and_hand
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        api=race.on(app, people).send(*disable(tia.user_id))))

    refused = people.send(*NO_MAP)

    assert gap["ran"] and answers["api"].status == 200, answers["api"].data()
    assert race.code(refused) == LAST and race.usable(app) == [SAM]


def test_two_processes_the_mapping_and_the_other_administrator_go(app, value_and_hand,
                                                                 people, tmp_path):
    sam, tia = value_and_hand

    answers = race.in_two_processes(app, tmp_path, ROUTES, (people, NO_MAP),
                                    (people, disable(tia.user_id)))

    assert race.outcome(answers) == [(200, None), LAST], race.outcome(answers)
    one_of_two_is_left(app)


def test_the_connection_and_the_other_administrator_go_at_once(app, admin, provisioned,
                                                              people, monkeypatch):
    """Sam signs in through the connection; the local administrator has a password.
    The connection is turned off and the local administrator is disabled."""
    sam_id = provisioned.user(SAM)
    assert admin.patch("/v1/users/%s" % sam_id, {"roles": ["admin"]}).status == 200
    provisioned.sign_in(SAM)
    off = ("PUT", "/v1/sso-connections/%s" % provisioned.connection["id"],
           dict(provisioned.settings, enabled=False))

    answers = race.at_once(app, monkeypatch, ROUTES, (people, off),
                           (race.on(app, people), disable(admin.user_id)))

    assert race.outcome(answers) == [(200, None), LAST], race.outcome(answers)
    one_of_two_is_left(app, among=(ADMIN, SAM))
