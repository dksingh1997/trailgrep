"""Every write of the administration routes asks its caller again, whichever way the
caller stopped being who they were.

A request is let in on what is stored when it arrives: the account is active, the
session or the key is good, the role gives the permission of the route. Then it waits
for its turn to write. The request that has the turn may be the one that takes any of
that away: an administrator disables the caller, takes the role away, ends their
sessions, deletes the account, revokes the key. Each of these is answered in full
before the caller's request writes, and the caller's request must then change
nothing: 401 when the caller can no longer act at all, 403 with its audit event when
only the right is gone.

The start of the story (a user manager who enables their own account again) is in
`test_auth_caller_asked_again.py`. Here is the whole table: every write route the
administration module registers, for a person and for the key of a service account,
and every way of losing the standing. A route that is added without a row fails
`test_the_table_has_every_write_route`.

Every interleaving is forced (`auth_racelib`); nothing sleeps.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import PASSWORD, Client

from trailgrep.api import Router
from trailgrep.api.routes import admin as routes
from trailgrep.auth.mfa import FACTORS

MONA, ANN = "mona@example.com", "ann@example.com"
DESK = {"name": "desk", "permissions": ["users:read", "users:manage", "keys:read",
                                        "keys:manage", "settings:read", "settings:write"]}
LOOKUP = {"name": "lookup", "permissions": ["users:read", "keys:read", "settings:read"]}
SPARE = {"name": "spare", "permissions": ["users:read"]}
SSO = {"name": "idp", "issuer": "https://idp.example.com", "client_id": "trailgrep-client",
       "client_secret": "client-secret-with-at-least-32-bytes!!"}

#: Every write route: the permission it needs, and a request that is within what the
#: holder of `desk` may do, so that it is answered 2xx when nothing happens meanwhile.
ROUTES = {
    "POST /v1/users": ("users:manage", lambda caller, made: caller.post("/v1/users", {
        "username": "new@example.com", "password": PASSWORD, "roles": ["lookup"]})),
    "PATCH /v1/users/{id}": ("users:manage", lambda caller, made: caller.patch(
        "/v1/users/%s" % made["ann"], {"name": "Ann A"})),
    "DELETE /v1/users/{id}": ("users:manage", lambda caller, made: caller.delete(
        "/v1/users/%s" % made["ann"])),
    "POST /v1/roles": ("users:manage", lambda caller, made: caller.post("/v1/roles", {
        "name": "fresh", "permissions": ["users:read"]})),
    "PUT /v1/roles/{id}": ("users:manage", lambda caller, made: caller.put(
        "/v1/roles/spare", {"permissions": ["users:read", "keys:read"]})),
    "DELETE /v1/roles/{id}": ("users:manage", lambda caller, made: caller.delete(
        "/v1/roles/spare")),
    "POST /v1/api-keys": ("keys:manage", lambda caller, made: caller.post("/v1/api-keys", {
        "name": "ci", "user_id": made["account"]})),
    "DELETE /v1/api-keys/{id}": ("keys:manage", lambda caller, made: caller.delete(
        "/v1/api-keys/%s" % made["key"])),
    "POST /v1/service-accounts": ("users:manage", lambda caller, made: caller.post(
        "/v1/service-accounts", {"name": "fresh", "roles": []})),
    "PUT /v1/service-accounts/{id}": ("users:manage", lambda caller, made: caller.put(
        "/v1/service-accounts/%s" % made["account"], {"roles": [], "description": "new"})),
    "DELETE /v1/service-accounts/{id}": ("users:manage", lambda caller, made: caller.delete(
        "/v1/service-accounts/%s" % made["account"])),
    "POST /v1/service-accounts/{id}/keys": ("keys:manage", lambda caller, made: caller.post(
        "/v1/service-accounts/%s/keys" % made["account"], {"name": "ci"})),
    "DELETE /v1/service-accounts/{id}/keys/{key_id}": (
        "keys:manage", lambda caller, made: caller.delete(
            "/v1/service-accounts/%s/keys/%s" % (made["account"], made["key"]))),
    "PUT /v1/settings/{name}": ("settings:write", lambda caller, made: caller.put(
        "/v1/settings/spare", {"value": {"n": 2}})),
    "DELETE /v1/settings/{name}": ("settings:write", lambda caller, made: caller.delete(
        "/v1/settings/spare")),
    "POST /v1/sso-connections": ("settings:write", lambda caller, made: caller.post(
        "/v1/sso-connections", dict(SSO, name="second"))),
    "PUT /v1/sso-connections/{id}": ("settings:write", lambda caller, made: caller.put(
        "/v1/sso-connections/%s" % made["sso"], dict(SSO, client_id="another-client"))),
    "DELETE /v1/sso-connections/{id}": ("settings:write", lambda caller, made: caller.delete(
        "/v1/sso-connections/%s" % made["sso"])),
    "POST /v1/scim-tokens": ("settings:write", lambda caller, made: caller.post(
        "/v1/scim-tokens", {"name": "second"})),
    "DELETE /v1/scim-tokens/{id}": ("settings:write", lambda caller, made: caller.delete(
        "/v1/scim-tokens/%s" % made["token"])),
    "DELETE /v1/sessions/{id}": ("users:manage", lambda caller, made: caller.delete(
        "/v1/sessions/%s" % made["session"])),
    "DELETE /v1/users/{id}/sessions": ("users:manage", lambda caller, made: caller.delete(
        "/v1/users/%s/sessions" % made["ann"])),
    "POST /v1/users/{id}/mfa/reset": ("users:manage", lambda caller, made: caller.post(
        "/v1/users/%s/mfa/reset" % made["ann"], {"reason": "lost phone"})),
}

KINDS = ("users", "roles", "groups", "api_keys", "settings", "sso_connections",
         "scim_tokens", "sessions", FACTORS)


def ok(response, status=(200, 201)):
    assert response.status in status, response.data()
    return response.json_body()


@pytest.fixture
def made(app, admin, member):
    """What the routes act on: Ann (signed in, with an authenticator), a role, a
    service account with a key, a setting, a single sign-on connection, a SCIM token."""
    for role in (DESK, LOOKUP, SPARE):
        ok(admin.post("/v1/roles", role))
    ann = member(ANN, "lookup")
    flow.enroll(app, ann)
    account = ok(admin.post("/v1/service-accounts", {"name": "spare", "roles": []}))["id"]
    ok(admin.put("/v1/settings/spare", {"value": {"n": 1}}))
    return {
        "ann": ann.user_id, "account": account,
        "session": app.auth.sessions.list_for(ann.user_id)[0].id,
        "key": ok(admin.post("/v1/service-accounts/%s/keys" % account, {"name": "old"}))["id"],
        "sso": ok(admin.post("/v1/sso-connections", SSO))["id"],
        "token": ok(admin.post("/v1/scim-tokens", {"name": "idp"}))["id"]}


@pytest.fixture
def person(member, made):
    """Mona, signed in, with the role `desk`."""
    return member(MONA, "desk")


@pytest.fixture
def program(app, admin, made):
    """The key of a service account with the role `desk`."""
    account = ok(admin.post("/v1/service-accounts", {"name": "ops", "roles": ["desk"]}))
    issued = ok(admin.post("/v1/service-accounts/%s/keys" % account["id"], {"name": "ops"}))
    client = Client(app, key=issued["key"])
    client.user_id, client.key_id = account["id"], issued["id"]
    return client


def stored(app):
    return {kind: {record.id: record.version for record in app.store.list_all(kind)}
            for kind in KINDS}


def changed(before, after):
    """What differs between two looks at the store: kind -> ids."""
    found = {}
    for kind in KINDS:
        ids = sorted(ident for ident in set(before[kind]) | set(after[kind])
                     if before[kind].get(ident) != after[kind].get(ident))
        if ids:
            found[kind] = ids
    return found


def test_the_table_has_every_write_route():
    router = Router()
    routes.register(router)
    writes = {"%s %s" % (route.method, route.pattern) for route in router.routes()
              if route.method not in ("GET", "HEAD", "OPTIONS")}
    assert writes == set(ROUTES)
    for route in router.routes():
        name = "%s %s" % (route.method, route.pattern)
        if name in ROUTES and route.permission:
            assert ROUTES[name][0] in route.permission, name


@pytest.mark.parametrize("who", ["person", "program"])
@pytest.mark.parametrize("route", sorted(ROUTES))
def test_control_each_request_goes_through_when_nothing_happens_meanwhile(
        request, app, made, route, who):
    """What is refused below is refused for what happened meanwhile, not for the
    request."""
    before = stored(app)
    answer = ROUTES[route][1](request.getfixturevalue(who), made)
    assert answer.status in (200, 201), (route, answer.status, answer.data())
    assert changed(before, stored(app)), route


# What an administrator does to a person, or to a service account, while a request of
# theirs waits; and the answer that request must then get.
LOST = {
    "person": {
        "disabled": (lambda admin, caller: admin.patch(
            "/v1/users/%s" % caller.user_id, {"active": False}), 401),
        "signed_out": (lambda admin, caller: admin.delete(
            "/v1/users/%s/sessions" % caller.user_id), 401),
        "deleted": (lambda admin, caller: admin.delete(
            "/v1/users/%s" % caller.user_id), 401),
        "demoted": (lambda admin, caller: admin.patch(
            "/v1/users/%s" % caller.user_id, {"roles": ["lookup"]}), 403),
    },
    "program": {
        "key_revoked": (lambda admin, caller: admin.delete(
            "/v1/service-accounts/%s/keys/%s" % (caller.user_id, caller.key_id)), 401),
        "turned_off": (lambda admin, caller: admin.put(
            "/v1/service-accounts/%s" % caller.user_id,
            {"roles": ["desk"], "enabled": False}), 401),
        "demoted": (lambda admin, caller: admin.put(
            "/v1/service-accounts/%s" % caller.user_id, {"roles": ["lookup"]}), 403),
    },
}
CASES = [(who, how, route) for who in sorted(LOST) for how in sorted(LOST[who])
         for route in sorted(ROUTES)]


@pytest.mark.parametrize("who,how,route", CASES,
                         ids=["%s %s: %s" % case for case in CASES])
def test_a_caller_who_lost_their_standing_while_the_request_waited_changes_nothing(
        request, app, admin, made, monkeypatch, who, how, route):
    caller = request.getfixturevalue(who)
    lose, expected = LOST[who][how]
    seen = {}

    def gap():
        # The caller's request has passed the door. Before it takes the write lock,
        # the administrator's request is answered in full.
        seen["answer"] = lose(admin, caller)
        seen["stored"] = stored(app)
        seen["events"] = len(flow.audit_events(app))

    state = race.at_the_door(monkeypatch, app, gap)
    answer = ROUTES[route][1](caller, made)

    assert state["ran"] and seen["answer"].status == 200, seen["answer"].data()
    difference = changed(seen["stored"], stored(app))
    assert (answer.status, difference) == (expected, {}), (
        "%s was %s (the administrator's request answered 200). Their own %s, which had "
        "been let in before and waited for its turn, then answered %d and changed %s"
        % (who, how, route, answer.status, difference or "nothing"))
    events = flow.audit_events(app)[seen["events"]:]
    if expected == 401:
        assert events == []
        return
    # The right is gone and the caller is still there: the refusal is in the audit
    # log once, under the caller's name, as it is for a request refused at the door.
    assert flow.error_code(answer) == "forbidden"
    assert ROUTES[route][0] in answer.json_body()["error"]["needs"]
    assert [(event["action"], event["outcome"]) for event in events] == [
        ("access.denied", "denied")], events
    assert events[0]["actor"].get("user_id", events[0]["actor"]["id"]) == caller.user_id


# Two more ways, on one route for each permission: the caller keeps the role and the
# role is narrowed, and the workspace starts to require two-step sign-in, which a
# session with only a password behind it does not satisfy.
MORE = {
    "role_narrowed": (lambda admin, caller: admin.put(
        "/v1/roles/desk", {"permissions": LOOKUP["permissions"]}), 403),
    "second_step_required": (lambda admin, caller: admin.put(
        "/v1/settings/auth", {"value": {"require_mfa": True}}), 401),
}


@pytest.mark.parametrize("how", sorted(MORE))
@pytest.mark.parametrize("route", ["POST /v1/users/{id}/mfa/reset", "POST /v1/api-keys",
                                   "DELETE /v1/sso-connections/{id}"])
def test_a_role_that_was_narrowed_or_a_session_that_no_longer_does_changes_nothing(
        app, admin, made, person, monkeypatch, route, how):
    lose, expected = MORE[how]
    seen = {}

    def gap():
        seen["answer"] = lose(admin, person)
        seen["stored"] = stored(app)

    state = race.at_the_door(monkeypatch, app, gap)
    answer = ROUTES[route][1](person, made)

    assert state["ran"] and seen["answer"].status == 200, seen["answer"].data()
    difference = changed(seen["stored"], stored(app))
    assert (answer.status, difference) == (expected, {}), (
        how, route, answer.status, answer.data(), difference)


# ------------------------------------------------- what needs no permission of a role


def test_a_session_that_was_ended_leaves_no_api_key_behind(app, admin, person, monkeypatch):
    """Anyone may make a key for themselves, and a key outlives the session it was made
    from. An administrator ends every session of Mona (her laptop was stolen). The
    request for a key that was sent from one of them a moment before is not served:
    there would be a key that works, made by a session that no longer exists."""
    seen = {}
    state = race.at_the_door(monkeypatch, app, lambda: seen.update(
        ended=admin.delete("/v1/users/%s/sessions" % person.user_id)))

    answer = person.post("/v1/api-keys", {"name": "mine"})

    assert state["ran"] and ok(seen["ended"])["revoked"] == 1
    keys = app.auth.keys.list_for(person.user_id)
    works = Client(app, key=answer.json_body().get("key")).get("/v1/me").status \
        if answer.status == 201 else None
    assert (answer.status, len(keys), works) == (401, 0, None), (
        "every session of %s was ended (answered 200). The request for an API key sent "
        "from one of them then answered %d: %d key(s) stored, and the key answers %s on "
        "GET /v1/me" % (MONA, answer.status, len(keys), works))


def test_self_service_keys_turned_off_while_the_request_waited(app, admin, member, made,
                                                               monkeypatch):
    """Ann holds no `keys:manage`; she may make her own keys while the workspace
    allows that. It is turned off, and her request that waited is refused like the
    next one."""
    ann = member("bea@example.com", "lookup")
    seen = {}
    state = race.at_the_door(monkeypatch, app, lambda: seen.update(off=admin.put(
        "/v1/settings/auth", {"value": {"self_service_keys": False}})))

    answer = ann.post("/v1/api-keys", {"name": "mine"})

    assert state["ran"] and seen["off"].status == 200, seen["off"].data()
    stored_keys = len(app.auth.keys.list_for(ann.user_id))
    assert (answer.status, flow.error_code(answer), stored_keys) == (403, "forbidden", 0), (
        answer.status, answer.data())
    assert ann.post("/v1/api-keys", {"name": "mine"}).status == 403


def session_of(client):
    """The id of the session a browser is signed in with."""
    return [item["id"] for item in ok(client.get("/v1/sessions"))["items"]
            if item["current"]][0]


def test_two_browsers_of_one_person_that_end_each_other_leave_one_signed_in(
        app, person, monkeypatch):
    """Mona is signed in twice and each browser ends the session of the other. The one
    whose turn comes second is no longer signed in when it comes, and ends nothing."""
    other = Client(app)
    assert other.login(MONA).status == 200
    mine, theirs = session_of(person), session_of(other)
    seen = {}
    state = race.at_the_door(monkeypatch, app, lambda: seen.update(
        second=other.delete("/v1/sessions/%s" % mine)))

    first = person.delete("/v1/sessions/%s" % theirs)

    assert state["ran"] and seen["second"].status == 200, seen["second"].data()
    left = [record.id for record in app.auth.sessions.list_for(person.user_id)]
    assert (first.status, left) == (401, [theirs]), (
        "the second browser ended the session of the first (answered 200). The request "
        "of the first to end the second, sent before that, then answered %d: %d of the "
        "two sessions are left" % (first.status, len(left)))
    assert other.get("/v1/me").status == 200
