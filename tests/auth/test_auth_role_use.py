"""A role is not deleted while anything still gives it, and a role that is created is
held by nobody.

The name of a role is written on users (what an administrator gave, what single
sign-on gave), on groups, on API keys, in the role mapping of single sign-on
connections and of SCIM. `DELETE /v1/roles/{id}` counts all of them in the transaction
that deletes, answers 409 `role_in_use` with the kinds and counts, and takes the name
off whatever carries it and gets nothing from it. `POST /v1/roles` takes the name off
whatever still carries it, so that nothing holds the new role unasked.

Every interleaving here is forced (`auth_racelib`); nothing sleeps.
"""

import importlib

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import Client, header
from auth_testlib import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeIdp

from trailgrep.auth.rbac import Principal


def roleuse():
    """The module that counts who holds a role, looked up when a test needs it."""
    return importlib.import_module("trailgrep.auth.roleuse")


ROLE = "night-shift"
OLD = {"name": ROLE, "permissions": ["query:run"], "indexes": ["main"]}
#: What someone makes later under the same name: it gives more.
NEW = {"name": ROLE, "permissions": ["query:run", "rules:write"], "indexes": ["*"]}
CONNECTION = {"name": "okta", "issuer": ISSUER, "client_id": CLIENT_ID,
              "client_secret": CLIENT_SECRET}
SCIM_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
SCIM_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


@pytest.fixture
def other(app, tmp_path):
    server = race.second_server(app, tmp_path)
    yield server
    race.close_server(server)


@pytest.fixture
def night(admin):
    made = admin.post("/v1/roles", OLD)
    assert made.status == 201, made.data()
    return ROLE


class Provider(object):
    """The fake identity provider, and the connection `okta` that trusts it."""

    def __init__(self, app, admin, clock):
        self.app, self.admin, self.idp, self.id = app, admin, FakeIdp(clock), None
        app.sso_transport = self.idp

    def connect(self, **maps):
        """Create the connection, or replace it, with these role maps and no others."""
        body = dict(CONNECTION, **maps)
        if self.id is None:
            made = self.admin.post("/v1/sso-connections", body)
            assert made.status == 201, made.data()
            self.id = made.json_body()["id"]
        else:
            made = self.admin.put("/v1/sso-connections/%s" % self.id, body)
            assert made.status == 200, made.data()
        return made

    def sign_in(self, **claims):
        """Alice signs in through the provider. Returns her browser."""
        browser = Client(self.app)
        started = browser.get("/v1/auth/oidc/start?connection=okta")
        assert started.status == 302, started.data()
        query = self.idp.authorize(header(started, "location"))
        self.idp.claims = claims
        back = browser.get("/v1/auth/oidc/callback?state=%s&code=good-code" % query["state"])
        assert back.status == 302 and "error=" not in header(back, "location"), \
            header(back, "location")
        return browser


@pytest.fixture
def provider(app, admin, clock):
    return Provider(app, admin, clock)


@pytest.fixture
def scim(app, admin):
    """`scim(method, path, body)`: the identity provider's SCIM client."""
    made = admin.post("/v1/scim-tokens", {"name": "okta"})
    assert made.status == 201, made.data()
    bearer = {"Authorization": "Bearer " + made.json_body()["token"]}

    def call(method, path, body=None, server=app):
        return Client(server).send(method, "/scim/v2" + path, body, headers=bearer)
    return call


def scim_user(scim, name, *values):
    made = scim("POST", "/Users", {"schemas": [SCIM_USER], "userName": name, "active": True,
                                   "roles": [{"value": value} for value in values]})
    assert made.status == 201, made.data()
    return made.json_body()["id"]


def scim_values(*values):
    return {"schemas": [SCIM_PATCH], "Operations": [
        {"op": "replace", "path": "roles", "value": [{"value": value} for value in values]}]}


def code(response):
    return response.status, flow.error_code(response)


def in_use(response):
    """What a refused deletion says is in the way: {kind: count}."""
    assert code(response) == (409, "role_in_use"), response.data()
    listed = response.json_body()["error"]["in_use"]
    assert all(0 < len(entry["names"]) <= roleuse().MAX_NAMES for entry in listed)
    return {entry["kind"]: entry["count"] for entry in listed}


def carrying(app, name=ROLE):
    """Every account, group and API key the name is written on."""
    found = []
    for record in app.store.list_all("users"):
        found += ["%s %s" % (record.body["username"], field)
                  for field in ("roles", "sso_roles") if name in (record.body.get(field) or [])]
    found += ["group %s" % record.body["name"] for record in app.store.list_all("groups")
              if name in (record.body.get("roles") or [])]
    found += ["key %s" % record.body["name"] for record in app.store.list_all("api_keys")
              if name in (record.body.get("roles") or [])]
    return found


def rights(app, username):
    """What an account may do, asked the way every request asks."""
    record = app.store.get_by_unique("users", username)
    return app.access.context(Principal("user", user_id=record.id)).permissions


def delete(client, name=ROLE):
    return client.delete("/v1/roles/%s" % name)


# --- service accounts and API keys ----------------------------------------------------------


def test_a_role_a_service_account_holds_is_not_deleted_and_does_not_come_back(app, admin,
                                                                             night):
    made = admin.post("/v1/service-accounts", {"name": "ci-deploy",
                                               "roles": ["analyst", night]})
    assert made.status == 201, made.data()
    ident = made.json_body()["id"]
    key = admin.post("/v1/service-accounts/%s/keys" % ident, {"name": "pipeline"})
    caller = Client(app, key=key.json_body()["key"])
    assert "rules:write" not in race.permissions(caller)

    refused = delete(admin)
    assert in_use(refused) == {"service_account": 1, "api_key": 1}
    assert "1 service account (ci-deploy), 1 API key (pipeline of ci-deploy)" \
        in flow.error_message(refused)

    # The account gives the role up. Its key still carries the name and gets nothing
    # from it, so it is not in the way; the deletion takes the name off the key.
    assert admin.put("/v1/service-accounts/%s" % ident, {"roles": ["analyst"]}).status == 200
    assert carrying(app) == ["key pipeline"]
    assert delete(admin).status == 200 and carrying(app) == []
    taken = [event for event in flow.audit_events(app) if event["action"] == "api_key.update"]
    assert len(taken) == 1 and taken[0]["actor"]["name"] == flow.ADMIN
    assert taken[0]["detail"]["reason"] == "the role night-shift was deleted"

    # A role made later under that name is nobody's. When the account is given it, a
    # key from before does not carry it; a key made now does.
    assert admin.post("/v1/roles", NEW).status == 201
    assert "rules:write" not in race.permissions(caller)
    assert admin.put("/v1/service-accounts/%s" % ident,
                     {"roles": ["analyst", night]}).status == 200
    assert "rules:write" not in race.permissions(caller)
    fresh = admin.post("/v1/service-accounts/%s/keys" % ident, {"name": "pipeline-2"})
    assert "rules:write" in race.permissions(Client(app, key=fresh.json_body()["key"]))


def test_a_key_made_while_its_role_is_deleted_gets_nothing_from_the_name(
        app, admin, member, night, other, monkeypatch):
    """Ann asks for a key that carries her roles. Her roles are read and the key is
    stored in one transaction, so an administrator who takes `night-shift` from her
    and deletes it has their turn before the key or after it, never between her roles
    being read and the key being stored: no key is stored with the name of a role
    that is gone."""
    ann = member("ann@example.com", "analyst", night)
    elsewhere = race.on(other, admin)
    answers = {}

    def gap():
        answers["taken"] = elsewhere.patch("/v1/users/%s" % ann.user_id,
                                           {"roles": ["analyst"]})
        answers["deleted"] = delete(elsewhere)

    state = race.inside(monkeypatch, app.auth.keys, "_expiry", gap)
    made = ann.post("/v1/api-keys", {"name": "mine"})

    assert state["ran"] and made.status == 201, made.data()
    assert (answers["taken"].status, answers["deleted"].status) == (503, 503), (
        "between the roles of the owner being read and the key being stored, another "
        "server process took the role away (%d) and deleted it (%d)"
        % (answers["taken"].status, answers["deleted"].status))
    caller = Client(app, key=made.json_body()["key"])
    # Their turn comes after the key: the deletion finds the name on it and takes it off.
    assert admin.patch("/v1/users/%s" % ann.user_id, {"roles": ["analyst"]}).status == 200
    assert carrying(app) == ["key mine"]
    assert delete(admin).status == 200 and carrying(app) == []
    assert admin.post("/v1/roles", NEW).status == 201
    assert admin.patch("/v1/users/%s" % ann.user_id,
                       {"roles": ["analyst", night]}).status == 200
    assert "rules:write" in race.permissions(ann)
    assert "rules:write" not in race.permissions(caller)


# --- single sign-on -------------------------------------------------------------------------


@pytest.mark.parametrize("maps", [
    {"default_roles": [ROLE]},
    {"group_role_map": {"secops": ["analyst", ROLE]}},
    {"role_mappings": [{"claim": "department", "value": "security", "roles": [ROLE]}]},
], ids=["default_roles", "group_role_map", "role_mappings"])
def test_a_role_a_single_sign_on_connection_names_is_not_deleted(admin, night, provider,
                                                                 maps):
    provider.connect(**maps)
    refused = delete(admin)
    assert in_use(refused) == {"sso_connection": 1}
    assert "1 single sign-on connection (okta)" in flow.error_message(refused)
    provider.connect()                                   # the map without the role
    assert delete(admin).status == 200


def test_what_single_sign_on_gave_goes_with_the_role_and_does_not_come_back(app, admin, night,
                                                                           provider):
    provider.connect(group_role_map={"secops": [night]})
    alice = provider.sign_in()
    assert race.permissions(alice) == {"query:run"}
    refused = delete(admin)
    assert in_use(refused) == {"sso_connection": 1, "sso_user": 1}
    assert "1 user through single sign-on (alice@example.com)" in flow.error_message(refused)

    # The map no longer names the role, and Alice has not signed in since: what her
    # last sign-in gave her is still on her account. The deletion takes it off.
    provider.connect(group_role_map={"secops": ["reader"]})
    assert carrying(app) == ["alice@example.com sso_roles"]
    assert delete(admin).status == 200 and carrying(app) == []
    taken = [event for event in flow.audit_events(app) if event["action"] == "user.update"
             and (event.get("detail") or {}).get("reason") == "the role night-shift was deleted"]
    assert len(taken) == 1 and taken[0]["changed"] == ["sso_roles"]

    assert admin.post("/v1/roles", NEW).status == 201
    assert race.permissions(alice) == set()
    assert "rules:write" not in race.permissions(provider.sign_in())   # the map gives reader


def test_a_sign_in_is_not_given_a_role_that_is_deleted_at_that_moment(app, admin, night,
                                                                     provider, other,
                                                                     monkeypatch):
    """The sign-in has looked up which of the mapped names are roles. A deletion of
    the role through another server process cannot land between that and the write of
    the user: it waits its turn, and then finds the connection and the user."""
    provider.connect(group_role_map={"secops": [night]})
    second = race.on(other, admin)
    answers = {}
    gap = race.inside(monkeypatch, app.sso, "_mapped_roles",
                      lambda: answers.update(deleted=delete(second)), after=True)

    alice = provider.sign_in()

    assert gap["ran"] and code(answers["deleted"]) == (503, "busy"), answers["deleted"].data()
    assert race.permissions(alice) == {"query:run"}
    assert in_use(delete(second)) == {"sso_connection": 1, "sso_user": 1}


def test_a_role_deleted_while_the_identity_provider_is_asked_is_not_written(app, admin, night,
                                                                           provider,
                                                                           monkeypatch):
    """The connection is read before the identity provider is asked, which takes a
    while. In that time an administrator takes the role out of the map and deletes it.
    The sign-in goes on with the map it read, and must not write the name."""
    provider.connect(group_role_map={"secops": ["reader", night]})
    answers = {}

    def gap():
        provider.connect(group_role_map={"secops": ["reader"]})
        answers["deleted"] = delete(admin)

    state = race.inside(monkeypatch, app.sso, "_provision", gap)
    alice = provider.sign_in()

    assert state["ran"] and answers["deleted"].status == 200, answers["deleted"].data()
    assert carrying(app) == []
    assert admin.post("/v1/roles", NEW).status == 201
    assert "rules:write" not in race.permissions(alice)


# --- SCIM -----------------------------------------------------------------------------------


def test_a_role_scim_gives_is_not_deleted(app, admin, night, scim):
    # through the role map of the setting `scim`
    assert admin.put("/v1/settings/scim", {"value": {"role_map": {"soc": night}}}).status == 200
    assert in_use(delete(admin)) == {"scim_mapping": 1}
    carol = scim_user(scim, "carol@example.com", "soc")
    assert rights(app, "carol@example.com") == {"query:run"}
    refused = delete(admin)
    assert in_use(refused) == {"scim_mapping": 1, "scim_user": 1}
    assert "1 SCIM role mapping (soc), 1 user through a SCIM role (carol@example.com)" \
        in flow.error_message(refused)
    # the value is mapped to another role: nothing gives this one any more
    assert admin.put("/v1/settings/scim",
                     {"value": {"role_map": {"soc": "reader"}}}).status == 200
    assert delete(admin).status == 200
    assert admin.post("/v1/roles", NEW).status == 201
    assert "rules:write" not in rights(app, "carol@example.com")

    # through its name: the role `scim:<value>`
    assert admin.post("/v1/roles", dict(OLD, name="scim:nights")).status == 201
    assert scim("PATCH", "/Users/%s" % carol, scim_values("soc", "nights")).status == 200
    assert in_use(delete(admin, "scim:nights")) == {"scim_user": 1}
    assert scim("PATCH", "/Users/%s" % carol, scim_values("soc")).status == 200
    assert delete(admin, "scim:nights").status == 200


# --- groups ---------------------------------------------------------------------------------


def test_a_role_a_group_has_is_not_deleted_and_the_keys_of_its_members_count(app, admin,
                                                                            member, night,
                                                                            scim):
    ann = member("ann@example.com", "analyst")
    made = scim("POST", "/Groups", {"schemas": [SCIM_GROUP], "displayName": "nights"})
    assert made.status == 201, made.data()
    # a group is given its roles in the store; no route does that
    app.store.patch("groups", made.json_body()["id"], {"roles": [night],
                                                       "members": [ann.user_id]})
    assert ann.post("/v1/api-keys", {"name": "mine"}).status == 201
    refused = delete(admin)
    assert in_use(refused) == {"group": 1, "api_key": 1}
    assert "1 group (nights), 1 API key (mine of ann@example.com)" in flow.error_message(refused)
    app.store.patch("groups", made.json_body()["id"], {"roles": []})
    assert delete(admin).status == 200 and carrying(app) == []


# --- every kind at once, and none -----------------------------------------------------------


def test_the_answer_names_every_kind_with_its_count(app, admin, night, provider, scim):
    for number in range(12):
        assert admin.post("/v1/users", {"username": "user%02d@example.com" % number,
                                        "roles": [night]}).status == 201
    assert admin.post("/v1/service-accounts", {"name": "ci-deploy",
                                               "roles": [night]}).status == 201
    provider.connect(default_roles=[night])
    provider.sign_in()
    assert admin.put("/v1/settings/scim", {"value": {"role_map": {
        "soc": night, "noc": night, "other": "reader"}}}).status == 200
    scim_user(scim, "carol@example.com", "noc")
    group = app.store.create("groups", {"name": "nights", "members": [], "roles": [night]})

    refused = delete(admin)
    assert in_use(refused) == {
        "user": 12, "service_account": 1, "group": 1, "sso_connection": 1, "sso_user": 1,
        "scim_mapping": 2, "scim_user": 1}
    listed = refused.json_body()["error"]["in_use"]
    assert [entry["kind"] for entry in listed] == [
        "user", "service_account", "group", "sso_connection", "sso_user", "scim_mapping",
        "scim_user"]
    assert len(listed[0]["names"]) == roleuse().MAX_NAMES and listed[5]["names"] == ["noc", "soc"]
    message = flow.error_message(refused)
    assert message.startswith("The role night-shift is still in use: 12 users (user00@")
    assert "user04@example.com and 7 more), 1 service account (ci-deploy), 1 group " \
           "(nights), 1 single sign-on connection (okta), 1 user through single sign-on " \
           "(alice@example.com), 2 SCIM role mappings (noc, soc), 1 user through a SCIM " \
           "role (carol@example.com). Take it from them first." in message
    assert admin.get("/v1/roles/%s" % night).status == 200 and group.id


def test_a_role_nothing_gives_is_deleted_and_touches_nobody(app, admin, member, night,
                                                            provider):
    ann = member("ann@example.com", "analyst")
    provider.connect(default_roles=["reader"], group_role_map={}, role_mappings=[])
    before = len(flow.audit_events(app))
    assert roleuse().RoleUse(app.access).holders(night) == []
    assert delete(admin).status == 200
    assert [event["action"] for event in flow.audit_events(app)[before:]] == ["role.delete"]
    assert delete(admin).status == 404
    assert race.permissions(ann) and admin.get("/v1/roles/%s" % night).status == 404


# --- something starts to give the role at the moment of its deletion ------------------------


@pytest.fixture
def scene(app, admin, provider, scim):
    """`scene(kind)` sets up one kind of holder. Returns (role, give): the role that
    is going to be deleted, and `give(server)`, which sends through that server the
    request that makes something of this kind give the role."""
    def build(kind):
        role = "scim:soc" if kind == "scim_user" else ROLE
        assert admin.post("/v1/roles", dict(OLD, name=role)).status == 201
        if kind == "service_account":
            robot = admin.post("/v1/service-accounts", {"name": "ci-deploy",
                                                        "roles": ["analyst"]}).json_body()["id"]
            return role, lambda server: race.on(server, admin).put(
                "/v1/service-accounts/%s" % robot, {"roles": ["analyst", role]})
        if kind == "sso_connection":
            provider.connect()
            return role, lambda server: race.on(server, admin).put(
                "/v1/sso-connections/%s" % provider.id, dict(CONNECTION, default_roles=[role]))
        if kind == "scim_mapping":
            return role, lambda server: race.on(server, admin).put(
                "/v1/settings/scim", {"value": {"role_map": {"soc": role}}})
        carol = scim_user(scim, "carol@example.com")
        return role, lambda server: scim("PATCH", "/Users/%s" % carol, scim_values("soc"),
                                         server=server)
    return build


KINDS = ["service_account", "sso_connection", "scim_mapping", "scim_user"]


@pytest.mark.parametrize("kind", KINDS)
def test_what_starts_to_give_a_role_right_before_its_deletion_is_counted(app, admin, scene,
                                                                        monkeypatch, kind):
    """The other request is answered in full right before the deletion takes the
    write lock: the deletion must count on what that request left."""
    role, give = scene(kind)
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(given=give(app)))

    deleted = delete(admin, role)

    assert gap["ran"] and answers["given"].status == 200, answers["given"].data()
    assert in_use(deleted) == {kind: 1}
    assert admin.get("/v1/roles/%s" % role).status == 200


@pytest.mark.parametrize("kind", KINDS)
def test_nothing_starts_to_give_a_role_inside_the_turn_of_its_deletion(app, admin, other,
                                                                      scene, monkeypatch,
                                                                      kind):
    """The deletion has counted and found nothing. The other request, through another
    server process, cannot land between that and the deletion. Sent again, it is
    refused or it names a role that does not exist, which gives nothing."""
    role, give = scene(kind)
    answers = {}
    gap = race.inside(monkeypatch, app.store, "delete",
                      lambda: answers.update(given=give(other)),
                      when=lambda stored, *args, **kwargs: stored == "roles")

    deleted = delete(admin, role)

    assert gap["ran"] and deleted.status == 200, deleted.data()
    busy = answers["given"]
    # SCIM has its own error body, and answers 500 with the reason for a store error
    assert busy.status == (500 if kind == "scim_user" else 503) and b"busy" in busy.data()
    again = give(other)
    if kind == "service_account":
        assert again.status == 400 and "does not exist" in flow.error_message(again)
    else:
        assert again.status == 200, again.data()
    assert carrying(app, role) == []
    assert all(role not in app.access.role_names(Principal("user", user_id=record.id))
               for record in app.store.list_all("users"))


# --- a role that is created -----------------------------------------------------------------


def test_a_role_that_is_created_is_held_by_nobody_whatever_was_left_behind(app, admin,
                                                                          member):
    """An older version, a restored backup or a write straight to the store can leave
    the name of a role that is gone on a user, a group or a key."""
    ann = member("ann@example.com", "analyst")
    made = ann.post("/v1/api-keys", {"name": "mine"})
    assert made.status == 201, made.data()
    caller = Client(app, key=made.json_body()["key"])
    app.store.mutate("users", ann.user_id, lambda body: body.update(
        roles=body["roles"] + [ROLE], sso_roles=[ROLE]))
    app.store.mutate("api_keys", made.json_body()["id"],
                     lambda body: body.update(roles=body["roles"] + [ROLE]))
    app.store.create("groups", {"name": "nights", "members": [ann.user_id], "roles": [ROLE]})
    assert len(carrying(app)) == 4 and "rules:write" not in race.permissions(ann)

    assert admin.post("/v1/roles", NEW).status == 201

    assert carrying(app) == []
    assert "rules:write" not in race.permissions(ann)
    assert "rules:write" not in race.permissions(caller)
    assert admin.get("/v1/users/%s" % ann.user_id).json_body()["roles"] == ["analyst"]
    why = "a role named night-shift was created; the name was left from a role that is gone"
    taken = [event for event in flow.audit_events(app)
             if (event.get("detail") or {}).get("reason") == why]
    assert sorted(event["action"] for event in taken) == [
        "api_key.update", "group.update", "user.update"]
    assert all(event["actor"]["name"] == flow.ADMIN for event in taken)
    # given now, it is held
    assert admin.patch("/v1/users/%s" % ann.user_id,
                       {"roles": ["analyst", ROLE]}).status == 200
    assert "rules:write" in race.permissions(ann)


def test_a_role_that_exists_keeps_its_holders_when_its_name_is_sent_again(app, admin, member,
                                                                         night):
    ann = member("ann@example.com", "analyst", night)
    again = admin.post("/v1/roles", NEW)
    assert again.status == 409, again.data()
    builtin = admin.post("/v1/roles", {"name": "analyst", "permissions": ["query:run"]})
    assert builtin.status in (400, 409), builtin.data()
    assert admin.get("/v1/users/%s" % ann.user_id).json_body()["roles"] == ["analyst", night]
    assert admin.get("/v1/roles/%s" % night).json_body()["permissions"] == ["query:run"]
    # the name of a built-in role is never taken off anything
    assert roleuse().RoleUse(app.access).forget("analyst", None) == {}
    assert roleuse().RoleUse(app.access).forget("no-such-role", None) == {}
    assert admin.get("/v1/users/%s" % ann.user_id).json_body()["roles"] == ["analyst", night]


def test_a_map_may_name_a_role_before_it_exists_and_gives_it_from_then_on(app, admin,
                                                                         provider):
    """The role mapping of a connection is an instruction, not a holder: it may name a
    role that does not exist, gives nothing until one is created, and nobody who
    signed in before holds the role when it is."""
    provider.connect(group_role_map={"secops": ["reader", ROLE]})
    alice = provider.sign_in()
    assert carrying(app) == [] and "rules:write" not in race.permissions(alice)
    assert admin.post("/v1/roles", NEW).status == 201
    assert "rules:write" not in race.permissions(alice)
    assert "rules:write" in race.permissions(provider.sign_in())
