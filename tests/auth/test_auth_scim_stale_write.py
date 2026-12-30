"""A SCIM write decides on what is stored at the moment it writes.

A `PATCH` read the user or the group, applied its operations to that copy and wrote
every attribute of the result back, and the read was outside the transaction of the
write. A change that another SCIM request made in between was undone by a PATCH that did
not mention it, and both were answered 200: a user the identity provider had just
deactivated was active again, and a member it had just removed from a group was a
member again and kept the group's roles.

What holds now: the read, the operations and the write are one store transaction, and
`PUT` and `DELETE` read what they decide on inside theirs.

The second request arrives after the first has read the resource and before it writes.
It goes through a second server on the same data directory, as another server process
would. Where the first request holds the write lock by then, the second is told that
the store is busy, has changed nothing, and the provider sends it again. Nothing sleeps.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import PASSWORD, Client

import trailgrep.auth.scim as scim_module
from trailgrep.auth.scim import Scim

PATCH_OP = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


def caller(server, token):
    client = Client(server)

    def call(method, path, body=None):
        response = client.send(method, "/scim/v2" + path, body,
                               headers={"authorization": "Bearer " + token}, csrf=False)
        return response.status, (None if response.status == 204 else response.json_body())
    return call


@pytest.fixture
def token(app, admin):
    return Scim(app.auth).create_token("okta", actor=None)[0]


@pytest.fixture
def provider(app, token):
    """The identity provider: a caller of `/scim/v2` with a SCIM token."""
    return caller(app, token)


@pytest.fixture
def beside(app, tmp_path, token):
    """The same provider, talking to a second server on the same data directory."""
    server = race.second_server(app, tmp_path)
    yield caller(server, token)
    race.close_server(server)


def new_user(provider, name):
    status, body = provider("POST", "/Users", {"userName": name, "active": True})
    assert status == 201, body
    return body["id"]


def patch(*operations):
    return {"schemas": [PATCH_OP], "Operations": list(operations)}


def in_the_gap(monkeypatch, second, owner=scim_module, name="apply_patch"):
    """Run `second()` once, right after the first request has done `owner.name`: it has
    read the resource by then and has not yet written."""
    state = race.inside(monkeypatch, owner, name,
                        lambda: state.update(second=second()), after=True)
    return state


def answered(gap, second):
    """What the request that arrived in between was answered in the end. If the first
    request held the write lock, it was told that the store is busy and changed nothing;
    the provider sends it again, after the first one."""
    assert gap["ran"]
    status, body = gap["second"]
    if status >= 500:
        status, body = second()
    return status, body


DEACTIVATE = patch({"op": "replace", "path": "active", "value": False})
RENAME = patch({"op": "replace", "path": "displayName", "value": "Alice Example"})


def test_control_one_after_the_other_the_deactivated_user_stays_deactivated(
        app, admin, provider):
    alice = new_user(provider, "alice@example.com")
    assert admin.patch("/v1/users/%s" % alice, {"password": PASSWORD}).status == 200
    assert provider("PATCH", "/Users/" + alice, DEACTIVATE)[0] == 200
    status, body = provider("PATCH", "/Users/" + alice, RENAME)
    assert (status, body["active"], body["displayName"]) == (200, False, "Alice Example")
    assert Client(app).login("alice@example.com").status == 401


def test_a_user_the_provider_deactivated_stays_deactivated(app, admin, provider, beside,
                                                          monkeypatch):
    """The provider deactivated Alice and was answered 200. A PATCH of her display name
    that had read her before must not write `active: true` back: she stays disabled,
    and a sign-in with the password an administrator had set for her is refused."""
    alice = new_user(provider, "alice@example.com")
    assert admin.patch("/v1/users/%s" % alice, {"password": PASSWORD}).status == 200

    def deactivate():
        return beside("PATCH", "/Users/" + alice, DEACTIVATE)
    gap = in_the_gap(monkeypatch, deactivate)

    status, body = provider("PATCH", "/Users/" + alice, RENAME)

    second = answered(gap, deactivate)
    assert status == 200 and second[0] == 200 and second[1]["active"] is False, (body, second)
    stored = app.store.get("users", alice).body
    shown = admin.get("/v1/users/%s" % alice).json_body()["status"]
    signed_in = Client(app).login("alice@example.com").status
    assert (stored.get("active"), shown, signed_in) == (False, "disabled", 401), (
        "the provider deactivated alice (answered 200) and a PATCH of her displayName, "
        "read before that, answered 200 with active=%r: the stored account has "
        "active=%r, GET /v1/users shows %r, and a sign-in with her password answers %d"
        % (body.get("active"), stored.get("active"), shown, signed_in))
    assert stored.get("display_name") == "Alice Example"      # and the rename is kept


def group_of(app, provider, *members):
    status, body = provider("POST", "/Groups", {
        "displayName": "secops", "members": [{"value": ident} for ident in members]})
    assert status == 201, body
    # "Push groups from the provider, then give each group roles in Trailgrep."
    app.store.mutate("groups", body["id"], lambda group: group.update({"roles": ["analyst"]}))
    return body["id"]


def roles_of(admin, ident):
    return admin.get("/v1/users/%s" % ident).json_body()["effective_roles"]


def remove(ident):
    return patch({"op": "remove", "path": 'members[value eq "%s"]' % ident})


def add(ident):
    return patch({"op": "add", "path": "members", "value": [{"value": ident}]})


def test_control_one_after_the_other_the_removed_member_is_gone(app, admin, provider):
    alice, bob = new_user(provider, "alice@example.com"), new_user(provider, "bob@example.com")
    group = group_of(app, provider, alice)
    assert roles_of(admin, alice) == ["analyst"]
    assert provider("PATCH", "/Groups/" + group, remove(alice))[0] == 200
    assert provider("PATCH", "/Groups/" + group, add(bob))[0] == 200
    assert app.store.get("groups", group).body["members"] == [bob]
    assert (roles_of(admin, alice), roles_of(admin, bob)) == ([], ["analyst"])


def test_a_member_the_provider_removed_from_a_group_does_not_keep_its_roles(
        app, admin, provider, beside, monkeypatch):
    """The provider took Alice out of the group and was answered 200. A PATCH that adds
    Bob and had read the member list before must not write her back."""
    alice, bob = new_user(provider, "alice@example.com"), new_user(provider, "bob@example.com")
    group = group_of(app, provider, alice)

    def take_out():
        return beside("PATCH", "/Groups/" + group, remove(alice))
    gap = in_the_gap(monkeypatch, take_out)

    status, body = provider("PATCH", "/Groups/" + group, add(bob))

    second = answered(gap, take_out)
    assert status == 200 and second[0] == 200, (body, second)
    members = app.store.get("groups", group).body["members"]
    assert (members, roles_of(admin, alice), roles_of(admin, bob)) == (
        [bob], [], ["analyst"]), (
        "the provider removed alice from the group (answered 200) and a PATCH that added "
        "bob, read before that, answered 200: the members are %r and alice's effective "
        "roles are %r" % (members, roles_of(admin, alice)))


def test_a_member_the_provider_added_to_a_group_is_not_dropped(
        app, admin, provider, beside, monkeypatch):
    """The other direction of the same write: two additions at the same moment are both
    answered 200, and both people are in the group and hold its role."""
    alice, bob = new_user(provider, "alice@example.com"), new_user(provider, "bob@example.com")
    group = group_of(app, provider)

    def add_alice():
        return beside("PATCH", "/Groups/" + group, add(alice))
    gap = in_the_gap(monkeypatch, add_alice)

    status, body = provider("PATCH", "/Groups/" + group, add(bob))

    second = answered(gap, add_alice)
    assert status == 200 and second[0] == 200, (body, second)
    members = app.store.get("groups", group).body["members"]
    assert sorted(members) == sorted([alice, bob]), (
        "two PATCHes each added one member and each answered 200; the members are %r"
        % members)
    assert (roles_of(admin, alice), roles_of(admin, bob)) == (["analyst"], ["analyst"])


def test_a_put_of_a_group_does_not_write_back_a_member_who_was_just_deleted(
        app, admin, provider, beside, monkeypatch):
    """`PUT /Groups/{id}` checks that every member is a user SCIM manages and then
    writes the list. A user who is deleted between the two must not stay in the group as
    an id that belongs to nobody."""
    alice = new_user(provider, "alice@example.com")
    group = group_of(app, provider)

    def delete_alice():
        return beside("DELETE", "/Users/" + alice)
    gap = in_the_gap(monkeypatch, delete_alice, Scim, "_group_fields")

    status, body = provider("PUT", "/Groups/" + group, {
        "displayName": "secops", "members": [{"value": alice}]})

    second = answered(gap, delete_alice)
    assert status == 200 and second[0] == 204, (body, second)
    members = app.store.get("groups", group).body["members"]
    assert app.store.find("users", alice) is None
    assert members == [], (
        "the group was written with member %r after that user was deleted" % members)


def test_a_put_that_deactivates_ends_what_was_made_a_moment_before(
        app, admin, provider, beside, monkeypatch):
    """`PUT` with `active: false` ends the user's sessions and keys when the stored
    account was active. Whether it was is read with the write lock held: a session that
    began right before the write is ended with the rest, and does not come back when
    the account is enabled again."""
    alice = new_user(provider, "alice@example.com")
    assert admin.patch("/v1/users/%s" % alice, {"password": PASSWORD}).status == 200
    assert provider("PATCH", "/Users/" + alice, DEACTIVATE)[0] == 200
    browser = Client(app)

    def enabled_and_signed_in():
        answer = beside("PATCH", "/Users/" + alice, patch(
            {"op": "replace", "path": "active", "value": True}))
        if answer[0] == 200:
            assert browser.login("alice@example.com").status == 200
        return answer
    real, gap = Scim._user_fields, {"ran": False}

    def fields(payload):
        found = real(payload)
        if not gap["ran"]:
            gap["ran"] = True
            enabled_and_signed_in()
        return found
    monkeypatch.setattr(Scim, "_user_fields", staticmethod(fields))

    status, body = provider("PUT", "/Users/" + alice, {
        "userName": "alice@example.com", "active": False})

    assert gap["ran"] and status == 200 and body["active"] is False, body
    assert app.store.get("users", alice).body.get("active") is False
    sessions = app.auth.sessions.list_for(alice)
    assert sessions == [], (
        "PUT active=false answered 200 and the disabled account still has %d session(s) "
        "that work again when it is enabled" % len(sessions))
    assert flow  # the helper module is imported for its path set-up
