"""Roles and service accounts: what a request decides on is what is stored at the moment
it writes.

- `PUT /v1/roles/{id}` skips the grant ceiling only when the role that is stored when
  it writes gives what was sent.
- `PUT /v1/service-accounts/{id}` keeps `enabled`, and measures what is a new grant,
  on the account as it is when it writes.
- `DELETE /v1/roles/{id}` counts the holders and deletes in one step, and whatever
  gives a role looks the role up in the step that writes its name.

Every interleaving here is forced (`auth_racelib`); nothing sleeps.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import PASSWORD, Client

CEILING = "grant_exceeds_own_rights"
WIDE = ["users:read", "users:manage", "query:run", "settings:read", "settings:write"]
NARROW = ["users:read", "users:manage", "query:run"]


@pytest.fixture
def other(app, tmp_path):
    server = race.second_server(app, tmp_path)
    yield server
    race.close_server(server)


@pytest.fixture
def lead(admin, member):
    """Mona holds the role `lead`, which lets her manage users and roles."""
    made = admin.post("/v1/roles", {"name": "lead", "permissions": WIDE, "indexes": ["*"]})
    assert made.status == 201, made.data()
    mona = member("mona@example.com", "lead")
    assert "settings:write" in race.permissions(mona)
    return mona


def code(response):
    return response.status, flow.error_code(response)


def detailed_refusals(app):
    """The audit events the ceiling writes for a refusal: who, what and why."""
    return [event for event in flow.audit_events(app)
            if event["action"] == "access.denied" and "why" in event.get("detail", {})]


# --- a role that is edited ------------------------------------------------------------------


def test_one_after_the_other_the_ceiling_refuses_to_widen_the_role_again(admin, lead):
    assert admin.put("/v1/roles/lead", {"permissions": NARROW, "indexes": ["*"]}).status == 200
    refused = lead.put("/v1/roles/lead", {"permissions": WIDE, "indexes": ["*"],
                                          "description": "team leads"})
    assert code(refused) == (403, CEILING), refused.data()
    assert "settings:write" not in race.permissions(lead)


def test_a_permission_an_administrator_took_out_of_a_role_is_not_put_back_by_its_holder(
        app, admin, lead, monkeypatch):
    """An administrator takes `settings:write` out of `lead`. Mona's own PUT of the
    role, with the permissions it had a moment ago, is on its way at that moment."""
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        narrowed=admin.put("/v1/roles/lead", {"permissions": NARROW, "indexes": ["*"]})))

    put = lead.put("/v1/roles/lead", {"permissions": WIDE, "indexes": ["*"],
                                      "description": "team leads"})

    assert gap["ran"] and answers["narrowed"].status == 200, answers["narrowed"].data()
    assert code(put) == (403, CEILING), put.data()
    stored = admin.get("/v1/roles/lead").json_body()
    assert sorted(stored["permissions"]) == sorted(NARROW)
    assert "settings:write" not in race.permissions(lead)
    # the refusal is in the audit log with its reason, as it is for one sent later
    refusals = detailed_refusals(app)
    assert len(refusals) == 1
    assert refusals[0]["detail"]["permissions"] == ["settings:read", "settings:write"]
    assert refusals[0]["actor"]["name"] == "mona@example.com"


def test_a_role_cannot_be_narrowed_inside_the_turn_of_its_edit(app, admin, lead, other,
                                                              monkeypatch):
    """Mona's PUT has compared the role with what she sent. The administrator's change,
    through another server process, cannot land between that and her write: it is told
    to try again, and then it is the last word."""
    second = race.on(other, admin)
    narrow = {"permissions": NARROW, "indexes": ["*"]}
    answers = {}
    gap = race.inside(monkeypatch, app.auth.ceiling, "check_role_change",
                      lambda: answers.update(narrowed=second.put("/v1/roles/lead", narrow)),
                      after=True)

    put = lead.put("/v1/roles/lead", {"permissions": WIDE, "indexes": ["*"],
                                      "description": "team leads"})

    assert gap["ran"] and put.status == 200, put.data()       # only the description changed
    assert code(answers["narrowed"]) == (503, "busy"), answers["narrowed"].data()
    assert "settings:write" in race.permissions(lead)          # nothing was taken away yet
    assert second.put("/v1/roles/lead", narrow).status == 200
    assert "settings:write" not in race.permissions(lead)
    assert code(lead.put("/v1/roles/lead", {"permissions": WIDE, "indexes": ["*"]})) \
        == (403, CEILING)


def test_a_stale_version_of_a_role_is_refused_and_a_refusal_keeps_the_role(app, admin, lead):
    read = lead.get("/v1/roles/lead").json_body()
    assert admin.put("/v1/roles/lead", {"permissions": NARROW, "indexes": ["*"],
                                        "version": read["version"]}).status == 200
    # the ceiling speaks first; a caller within it is told about the version
    assert code(lead.put("/v1/roles/lead", {"permissions": WIDE, "indexes": ["*"],
                                            "version": read["version"]})) == (403, CEILING)
    stale = lead.put("/v1/roles/lead", {"permissions": NARROW, "indexes": ["*"],
                                        "description": "x", "version": read["version"]})
    assert code(stale) == (409, "version_conflict"), stale.data()
    now = admin.get("/v1/roles/lead").json_body()
    assert now["version"] == read["version"] + 1 and not now.get("description")
    assert admin.put("/v1/roles/missing", {"permissions": NARROW}).status == 404


# --- a role that is deleted -----------------------------------------------------------------


@pytest.fixture
def night(admin):
    made = admin.post("/v1/roles", {"name": "night-shift", "permissions": ["query:run"],
                                    "indexes": ["main"]})
    assert made.status == 201, made.data()
    return "night-shift"


def held_but_gone(app):
    """(user, role name) for every role name a user holds that is no role."""
    return [(record.body["username"], name) for record in app.store.list_all("users")
            for name in record.body.get("roles") or [] if app.access.role(name) is None]


def test_a_role_that_is_deleted_is_held_by_nobody(app, admin, member, night, monkeypatch):
    """One administrator deletes `night-shift` while another gives it to Ann. The grant
    is answered in full right before the deletion takes the write lock."""
    ann = member("ann@example.com", "analyst")
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(granted=admin.patch(
        "/v1/users/%s" % ann.user_id, {"roles": ["analyst", night]})))

    deleted = admin.delete("/v1/roles/%s" % night)

    assert gap["ran"] and answers["granted"].status == 200, answers["granted"].data()
    assert code(deleted) == (409, "role_in_use"), deleted.data()
    assert "ann@example.com" in flow.error_message(deleted)
    assert held_but_gone(app) == [] and admin.get("/v1/roles/%s" % night).status == 200


def test_a_role_cannot_be_given_inside_the_turn_of_its_deletion(app, admin, member, night,
                                                               other, monkeypatch):
    """The deletion has counted the holders. A grant through another server process
    cannot land between that and the deletion; sent again, the role is gone."""
    ann = member("ann@example.com", "analyst")
    second = race.on(other, admin)
    grant = {"roles": ["analyst", night]}
    answers = {}
    gap = race.inside(monkeypatch, app.store, "delete", lambda: answers.update(
        granted=second.patch("/v1/users/%s" % ann.user_id, grant)),
        when=lambda kind, *args, **kwargs: kind == "roles")

    deleted = admin.delete("/v1/roles/%s" % night)

    assert gap["ran"] and deleted.status == 200, deleted.data()
    assert code(answers["granted"]) == (503, "busy"), answers["granted"].data()
    again = second.patch("/v1/users/%s" % ann.user_id, grant)
    assert again.status == 400 and "does not exist" in flow.error_message(again)
    assert held_but_gone(app) == []
    # a role made later under that name is nobody's until it is given
    assert admin.post("/v1/roles", {"name": night, "indexes": ["*"],
                                    "permissions": ["query:run", "rules:write"]}).status == 201
    assert "rules:write" not in race.permissions(ann)


def test_a_deletion_that_waits_for_a_grant_finds_the_holder(app, admin, member, night,
                                                           monkeypatch):
    """The grant is being written; the deletion waits for the write lock (a thread of
    its own, the store's usual patience) and then counts the holders."""
    ann = member("ann@example.com", "analyst")
    reached = race.at_the_write_lock(monkeypatch, app.store, "second")
    second = race.on(app, admin)
    started = {}

    def gap():
        started["thread"], started["answers"] = race.on_a_thread(
            "second", lambda: second.delete("/v1/roles/%s" % night))
        assert reached.wait(race.WAIT)

    state = race.inside(monkeypatch, app.auth, "set_roles", gap, after=True)
    granted = admin.patch("/v1/users/%s" % ann.user_id, {"roles": ["analyst", night]})
    race.ended(started["thread"])

    assert state["ran"] and granted.status == 200, granted.data()
    assert code(started["answers"]["got"]) == (409, "role_in_use")
    assert held_but_gone(app) == []


@pytest.mark.parametrize("made", ["user", "service account", "changed service account"])
def test_a_role_deleted_while_an_account_is_made_with_it_is_refused(app, admin, night,
                                                                    monkeypatch, made):
    """The role is looked up, then the account is written. A deletion of the role in
    between (nobody holds it yet) is answered 200, so the account must not keep it."""
    robot = admin.post("/v1/service-accounts", {"name": "ci-deploy", "roles": ["analyst"]})
    assert robot.status == 201, robot.data()
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        deleted=admin.delete("/v1/roles/%s" % night)))

    if made == "user":
        answer = admin.post("/v1/users", {"username": "ann@example.com",
                                          "password": PASSWORD, "roles": [night]})
    elif made == "service account":
        answer = admin.post("/v1/service-accounts", {"name": "nightly", "roles": [night]})
    else:
        answer = admin.put("/v1/service-accounts/%s" % robot.json_body()["id"],
                           {"roles": ["analyst", night]})

    assert gap["ran"] and answers["deleted"].status == 200, answers["deleted"].data()
    assert answer.status == 400 and "does not exist" in flow.error_message(answer), \
        answer.data()
    assert held_but_gone(app) == []
    assert app.store.get_by_unique("users", "ann@example.com") is None
    assert app.store.get_by_unique("users", "nightly") is None


# --- a service account that is changed ------------------------------------------------------


@pytest.fixture
def robot(app, admin):
    """The service account `ci-deploy` with one key. Returns (id, a caller with the key)."""
    made = admin.post("/v1/service-accounts", {"name": "ci-deploy", "roles": ["analyst"]})
    assert made.status == 201, made.data()
    ident = made.json_body()["id"]
    key = admin.post("/v1/service-accounts/%s/keys" % ident, {"name": "pipeline"})
    assert key.status == 201, key.data()
    caller = Client(app, key=key.json_body()["key"])
    assert caller.get("/v1/me").status == 200
    return ident, caller


def test_a_service_account_that_was_just_turned_off_stays_off(app, admin, member, robot,
                                                              monkeypatch):
    """An administrator turns `ci-deploy` off (its key leaked). A change of its
    description, which says nothing about `enabled`, is on its way at that moment."""
    ident, caller = robot
    bea = member("bea@example.com", "admin")
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(off=admin.put(
        "/v1/service-accounts/%s" % ident, {"roles": ["analyst"], "enabled": False})))

    described = bea.put("/v1/service-accounts/%s" % ident,
                        {"roles": ["analyst"], "description": "deploys the rules"})

    assert gap["ran"] and answers["off"].json_body()["enabled"] is False
    assert described.status == 200, described.data()
    now = admin.get("/v1/service-accounts/%s" % ident).json_body()
    assert (now["enabled"], now["description"]) == (False, "deploys the rules")
    assert described.json_body()["enabled"] is False
    assert caller.get("/v1/me").status == 401             # the leaked key stays dead


def test_a_service_account_cannot_be_turned_off_inside_the_turn_of_its_change(
        app, admin, member, robot, other, monkeypatch):
    """The change of the description has read the account. Turning it off through
    another server process cannot land between that and the write; sent again, it is
    the last word."""
    ident, caller = robot
    bea = member("bea@example.com", "admin")
    second = race.on(other, admin)
    off = {"roles": ["analyst"], "enabled": False}
    answers = {}
    gap = race.inside(monkeypatch, app.auth, "_check_roles", lambda: answers.update(
        off=second.put("/v1/service-accounts/%s" % ident, off)), after=True)

    described = bea.put("/v1/service-accounts/%s" % ident,
                        {"roles": ["analyst"], "description": "deploys the rules"})

    assert gap["ran"] and described.status == 200, described.data()
    assert code(answers["off"]) == (503, "busy"), answers["off"].data()
    assert caller.get("/v1/me").status == 200              # nothing was turned off yet
    assert second.put("/v1/service-accounts/%s" % ident, off).json_body()["enabled"] is False
    assert caller.get("/v1/me").status == 401


def test_roles_taken_from_a_service_account_are_not_put_back_past_the_ceiling(
        app, admin, lead, robot, monkeypatch):
    """Mona may manage users, and `ci-deploy` holds a role she could not give. Her
    change of its description, with the roles it had a moment ago, is on its way when
    an administrator takes that role away: by her turn, sending it is a grant."""
    ident, _ = robot
    strong = ["analyst", "detection_engineer"]
    assert admin.put("/v1/service-accounts/%s" % ident, {"roles": strong}).status == 200
    kept = lead.put("/v1/service-accounts/%s" % ident, {"roles": strong, "description": "a"})
    assert kept.status == 200, kept.data()                 # nothing new is given
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(taken=admin.put(
        "/v1/service-accounts/%s" % ident, {"roles": ["analyst"]})))

    put = lead.put("/v1/service-accounts/%s" % ident, {"roles": strong, "description": "b"})

    assert gap["ran"] and answers["taken"].status == 200, answers["taken"].data()
    assert code(put) == (403, CEILING), put.data()
    now = admin.get("/v1/service-accounts/%s" % ident).json_body()
    assert (now["roles"], now["description"]) == (["analyst"], "")
    assert len(detailed_refusals(app)) == 1


def test_a_stale_version_of_a_service_account_is_refused(app, admin, robot):
    ident, caller = robot
    read = admin.get("/v1/service-accounts/%s" % ident).json_body()
    assert admin.put("/v1/service-accounts/%s" % ident,
                     {"roles": ["analyst"], "enabled": False,
                      "version": read["version"]}).status == 200
    stale = admin.put("/v1/service-accounts/%s" % ident,
                      {"roles": ["analyst"], "enabled": True, "version": read["version"]})
    assert code(stale) == (409, "version_conflict"), stale.data()
    assert code(admin.put("/v1/service-accounts/%s" % ident,
                          {"roles": ["analyst"], "version": "1"})) == (400, "invalid_resource")
    assert admin.get("/v1/service-accounts/%s" % ident).json_body()["enabled"] is False
    assert caller.get("/v1/me").status == 401
