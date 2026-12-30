"""A caller whose account is disabled, or whose right is taken away, while their request
waits for its turn does not get the request through.

The permission of a route is checked before its handler asks the store for the write
lock. The administrator's disabling holds that lock. A request of the person who is
being disabled that arrived meanwhile was let in on what was stored before, waits for
its turn, and would then run as if nothing had happened: a user manager enabled their
own account again, and a service account turned itself on again with its own key.
Every route that changes users, roles, keys or service accounts asks the caller again
as the first statement inside its transaction. No order of the two requests leaves
the account enabled: if the caller's request is first it changes nothing and the
disabling follows; if the disabling is first the caller's request is answered 401.

Every interleaving is forced (`auth_racelib`); nothing sleeps.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import PASSWORD, Client

MONA = "mona@example.com"


@pytest.fixture
def people(admin, member):
    """Mona may manage users and is not an administrator."""
    made = admin.post("/v1/roles", {"name": "people",
                                    "permissions": ["users:read", "users:manage"]})
    assert made.status == 201, made.data()
    return member(MONA, "people")


def state(app, client):
    record = app.store.get("users", client.user_id)
    return record.body.get("active") is not False


def test_control_one_after_the_other_the_disabled_manager_is_refused(app, admin, people):
    """The same two requests, one after the other: the account stays disabled."""
    assert admin.patch("/v1/users/%s" % people.user_id, {"active": False}).status == 200
    late = people.patch("/v1/users/%s" % people.user_id, {"active": True})
    assert late.status == 401, late.data()
    assert state(app, people) is False
    assert Client(app).login(MONA).status == 401


def test_a_manager_who_is_being_disabled_does_not_enable_their_own_account_again(
        app, admin, people, monkeypatch):
    """What is lost: the administrator was answered 200 for disabling Mona (an account
    that manages users), and Mona is enabled and signs in with her password as before.
    Her request waited for the write lock on a thread of its own while the disabling
    held it."""
    reached = race.at_the_write_lock(monkeypatch, app.store, "second")
    second = race.on(app, people)
    started = {}

    def gap():
        # The administrator's request holds the write lock here (it is inside its
        # transaction, about to disable). Mona's request arrives now.
        started["thread"], started["answers"] = race.on_a_thread(
            "second", lambda: second.patch("/v1/users/%s" % people.user_id,
                                           {"active": True}))
        assert reached.wait(race.WAIT)

    gap_state = race.inside(monkeypatch, app.auth, "disable_user", gap)
    first = admin.patch("/v1/users/%s" % people.user_id, {"active": False})
    race.ended(started["thread"])
    late = started["answers"]["got"]

    assert gap_state["ran"] and first.status == 200, first.data()
    assert first.json_body()["active"] is False
    signed_in = Client(app).login(MONA)
    assert (late.status, state(app, people), signed_in.status) == (401, False, 401), (
        "the administrator disabled %s (PATCH answered 200, active=false). Her own PATCH "
        "{\"active\": true}, which had been let in before and waited for the write lock, "
        "then answered %d: the account is %s, and a sign-in with her password answers %d"
        % (MONA, late.status, "enabled" if state(app, people) else "disabled",
           signed_in.status))


def test_the_same_when_the_disabling_is_answered_right_before_her_request_takes_the_lock(
        app, admin, people, monkeypatch):
    """The other place of the same gap: Mona's request has passed the permission check
    and has not yet asked for the write lock when the disabling is answered in full."""
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        second=admin.patch("/v1/users/%s" % people.user_id, {"active": False})))

    first = people.patch("/v1/users/%s" % people.user_id, {"active": True})

    assert gap["ran"] and answers["second"].status == 200, answers["second"].data()
    assert answers["second"].json_body()["active"] is False
    events = [event for event in flow.audit_events(app)
              if event.get("action") in ("user.update", "users.update")]
    assert (first.status, state(app, people)) == (401, False), (
        "the disabling was answered 200 (active=false) and then the PATCH {\"active\": "
        "true} of the disabled account itself answered %d: the account is %s (%d audit "
        "events of a user change)" % (first.status,
                                      "enabled" if state(app, people) else "disabled",
                                      len(events)))


PEOPLE = {"name": "sync-people", "permissions": ["users:read", "users:manage"]}


def service_account(admin, app):
    assert admin.post("/v1/roles", PEOPLE).status == 201
    account = admin.post("/v1/service-accounts", {"name": "hr-sync",
                                                  "roles": ["sync-people"]})
    assert account.status == 201, account.data()
    ident = account.json_body()["id"]
    issued = admin.post("/v1/service-accounts/%s/keys" % ident, {"name": "sync"})
    assert issued.status == 201, issued.data()
    return ident, Client(app, key=issued.json_body()["key"])


def test_control_a_service_account_that_was_turned_off_cannot_turn_itself_on(app, admin):
    ident, sync = service_account(admin, app)
    off = admin.put("/v1/service-accounts/%s" % ident, {"roles": ["sync-people"],
                                                        "enabled": False})
    assert off.status == 200 and off.json_body()["enabled"] is False
    late = sync.put("/v1/service-accounts/%s" % ident, {"roles": ["sync-people"],
                                                         "enabled": True})
    assert late.status == 401, late.data()
    assert admin.get("/v1/service-accounts/%s" % ident).json_body()["enabled"] is False


def test_a_service_account_that_is_being_turned_off_does_not_turn_itself_on_again(
        app, admin, monkeypatch):
    """What is lost: the administrator turned the service account off (200, "stops all
    its keys at once") and it is on again with every key working, because a PUT sent
    with its own key had passed the permission check before. Turning an account off
    keeps its keys, so nothing has to be made again: the key that did it works on."""
    ident, sync = service_account(admin, app)
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        second=admin.put("/v1/service-accounts/%s" % ident, {"roles": ["sync-people"],
                                                             "enabled": False})))

    first = sync.put("/v1/service-accounts/%s" % ident, {"roles": ["sync-people"],
                                                          "enabled": True})

    assert gap["ran"] and answers["second"].status == 200, answers["second"].data()
    assert answers["second"].json_body()["enabled"] is False
    enabled = admin.get("/v1/service-accounts/%s" % ident).json_body()["enabled"]
    works = sync.get("/v1/users").status
    assert (first.status, enabled, works) == (401, False, 401), (
        "the administrator turned hr-sync off (PUT answered 200, enabled=false). A PUT "
        "{\"enabled\": true} sent with the account's own key, let in before that, then "
        "answered %d: enabled is %r and the key answers %d on GET /v1/users"
        % (first.status, enabled, works))


# --------------------------------------------------------------- every other route


def things(admin):
    """What the other routes act on: a user, a role and a service account."""
    assert admin.post("/v1/roles", {"name": "spare", "permissions": ["query:run"]}).status == 201
    account = admin.post("/v1/service-accounts", {"name": "spare", "roles": []})
    assert account.status == 201, account.data()
    return {"user": flow.new_user(admin, "ann@example.com", "analyst"),
            "account": account.json_body()["id"]}


ROUTES = {
    "create_user": lambda caller, made: caller.post("/v1/users", {
        "username": "new@example.com", "password": PASSWORD, "roles": ["analyst"]}),
    "delete_user": lambda caller, made: caller.delete("/v1/users/%s" % made["user"]),
    "change_another_user": lambda caller, made: caller.patch(
        "/v1/users/%s" % made["user"], {"name": "Ann A"}),
    "create_role": lambda caller, made: caller.post("/v1/roles", {
        "name": "fresh", "permissions": ["query:run"]}),
    "update_role": lambda caller, made: caller.put("/v1/roles/spare", {
        "permissions": ["query:run", "alerts:read"]}),
    "delete_role": lambda caller, made: caller.delete("/v1/roles/spare"),
    "create_service_account": lambda caller, made: caller.post("/v1/service-accounts", {
        "name": "fresh", "roles": []}),
    "delete_service_account": lambda caller, made: caller.delete(
        "/v1/service-accounts/%s" % made["account"]),
}


def stored(app):
    return ({user.id: user.body.get("display_name") for user in app.store.list_all("users")},
            {role.id: role.body.get("permissions") for role in app.store.list_all("roles")})


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_a_caller_disabled_while_the_request_waited_changes_nothing(
        app, admin, people, monkeypatch, route):
    made = things(admin)
    before = stored(app)
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        second=admin.patch("/v1/users/%s" % people.user_id, {"active": False})))

    first = ROUTES[route](people, made)

    assert gap["ran"] and answers["second"].status == 200, answers["second"].data()
    assert (first.status, stored(app)) == (401, before), (route, first.status, first.data())


def test_a_right_taken_away_while_the_request_waited_is_refused_and_audited(
        app, admin, people, monkeypatch):
    """Mona stays signed in and loses the role that let her manage users."""
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        second=admin.patch("/v1/users/%s" % people.user_id, {"roles": ["analyst"]})))

    first = people.post("/v1/roles", {"name": "fresh", "permissions": ["query:run"]})

    assert gap["ran"] and answers["second"].status == 200, answers["second"].data()
    assert (first.status, flow.error_code(first)) == (403, "forbidden"), first.data()
    assert app.store.find("roles", "fresh") is None
    denied = [event for event in flow.audit_events(app)
              if event.get("action") == "access.denied"
              and (event.get("actor") or {}).get("id") == people.user_id]
    assert len(denied) == 1, denied
