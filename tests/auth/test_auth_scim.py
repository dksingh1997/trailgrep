"""SCIM 2.0: every operation, called directly as a function.

No SCIM client or identity provider is involved. The payloads follow the shapes that
RFC 7644 describes, plus the variants some providers send (booleans as text, a remove
operation that lists members in its value).
"""

import json

import pytest
from auth_testlib import PASSWORD

from trailgrep.auth import Unauthenticated
from trailgrep.auth import scim as scim_module
from trailgrep.auth.scim import Scim

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


@pytest.fixture
def scim(auth):
    return Scim(auth)


@pytest.fixture
def token(scim):
    return scim.create_token("okta")[0]


@pytest.fixture
def call(scim, token):
    def run(method, path, body=None, query=None, expect=None):
        status, payload = scim.handle_scim(method, path, query or {}, body, token)
        if expect is not None:
            assert status == expect, payload
        return status, payload
    return run


def user_payload(name="alice@example.com", **changes):
    body = {"schemas": [USER], "userName": name, "externalId": "okta-" + name,
            "name": {"givenName": "Alice", "familyName": "Example"},
            "emails": [{"value": name, "type": "work", "primary": True}], "active": True}
    body.update(changes)
    return {key: value for key, value in body.items() if value is not None}


def make_user(call, name="alice@example.com", **changes):
    return call("POST", "/Users", user_payload(name, **changes), expect=201)[1]


def patch(*operations):
    return {"schemas": [PATCH], "Operations": list(operations)}


def is_error(payload, status, scim_type=None):
    assert payload["schemas"] == [ERROR] and payload["status"] == str(status)
    assert isinstance(payload["detail"], str) and payload["detail"]
    assert payload.get("scimType") == scim_type
    return True


# --- bearer token ------------------------------------------------------------------------------

def test_requests_need_a_valid_bearer_token(scim, token, auth, store, clock):
    admin = auth.create_user("root", PASSWORD, roles=["admin"])
    api_key, _ = auth.keys.create(admin.id, "k")
    session_token, _ = auth.login("root", PASSWORD)
    for bad in (None, "", "nope", token + "x", token[:-1], token.upper(), api_key, session_token,
                "Bearer", "Basic " + token, 5, ["x"], "pscim_" + "a" * 43):
        status, body = scim.handle_scim("GET", "/Users", {}, None, bad)
        assert status == 401 and is_error(body, 401)
        status, body = scim.handle_scim("GET", "/ServiceProviderConfig", {}, None, bad)
        assert status == 401
    assert scim.handle_scim("GET", "/Users", {}, None, token)[0] == 200
    assert scim.handle_scim("GET", "/Users", {}, None, "Bearer " + token)[0] == 200
    assert scim.handle_scim("GET", "/Users", {}, None, "bearer " + token)[0] == 200


def test_token_is_stored_hashed_and_shown_once(scim, store):
    token, record = scim.create_token("entra", actor="usr_admin")
    assert token.startswith("pscim_") and len(token) == 49
    assert record.body["prefix"] == token[:10] and "token_hash" not in record.body
    dump = json.dumps([item.to_dict() for item in store.list("scim_tokens")]
                      + store.drain_audit())
    assert token not in dump and token[10:] not in dump
    private = store.get("scim_tokens", record.id, private=True).body["token_hash"]
    assert len(private) == 64 and private != token


def test_expired_and_revoked_tokens_stop_working(scim, clock):
    short, record = scim.create_token("short", expires_in_days=1)
    other, other_record = scim.create_token("other")
    assert scim.handle_scim("GET", "/Users", {}, None, short)[0] == 200
    clock.advance(86400)
    assert scim.handle_scim("GET", "/Users", {}, None, short)[0] == 401
    assert scim.revoke_token(other_record.id) is True
    assert scim.handle_scim("GET", "/Users", {}, None, other)[0] == 401
    assert scim.revoke_token(other_record.id) is False


def test_failed_scim_authentication_is_audited(scim, store):
    store.ack_audit([event["id"] for event in store.drain_audit()])
    scim.handle_scim("GET", "/Users", {}, None, "pscim_wrong")
    events = store.drain_audit()
    assert [(e["action"], e["outcome"]) for e in events] == [("auth.scim", "failure")]
    assert "pscim_wrong" not in json.dumps(events)


# --- Users: create and read ------------------------------------------------------------------

def test_create_user(call, store, auth):
    status, body = call("POST", "/Users", user_payload(password="Sup3r-secret-pass"))
    assert status == 201
    assert body["schemas"] == [USER] and body["userName"] == "alice@example.com"
    assert body["active"] is True and body["externalId"] == "okta-alice@example.com"
    assert body["emails"] == [{"value": "alice@example.com", "primary": True, "type": "work"}]
    assert body["name"] == {"formatted": "Alice Example", "givenName": "Alice",
                            "familyName": "Example"}
    assert body["displayName"] == "Alice Example" and body["roles"] == [] and body["groups"] == []
    meta = body["meta"]
    assert meta["resourceType"] == "User" and meta["location"] == "/scim/v2/Users/" + body["id"]
    assert meta["version"] == 'W/"1"' and meta["created"] == meta["lastModified"]
    assert "password" not in body
    stored = store.get("users", body["id"], private=True).body
    assert stored["source"] == "scim" and stored["roles"] == []
    assert "password_hash" not in stored                      # SCIM never sets a password
    with pytest.raises(Unauthenticated):
        auth.login("alice@example.com", "Sup3r-secret-pass")


def test_create_user_conflicts_and_bad_payloads(call, auth):
    make_user(call)
    auth.create_user("local-admin", PASSWORD, roles=["admin"])
    for name in ("alice@example.com", "ALICE@example.com", "local-admin"):
        status, body = call("POST", "/Users", user_payload(name))
        assert status == 409 and is_error(body, 409, "uniqueness")
    for payload, kind in ((None, "invalidSyntax"), ([], "invalidSyntax"), ("x", "invalidSyntax"),
                          ({"schemas": [USER]}, "invalidValue"),
                          (user_payload(userName="  "), "invalidValue"),
                          (user_payload("b@example.com", active="maybe"), "invalidValue"),
                          (user_payload("b@example.com", emails="b@example.com"), "invalidValue"),
                          (user_payload("b@example.com", roles=["admin"]), "invalidValue"),
                          (user_payload("b@example.com", roles=[{"display": "x"}]), "invalidValue"),
                          (user_payload("b@example.com", externalId=7), "invalidValue"),
                          (user_payload("has space"), "invalidValue")):
        status, body = call("POST", "/Users", payload)
        assert status == 400 and is_error(body, 400, kind), payload


def test_get_user_and_what_scim_cannot_see(call, auth, store):
    made = make_user(call)
    status, body = call("GET", "/Users/" + made["id"])
    assert status == 200 and body == made
    local = auth.create_user("local-admin", PASSWORD, roles=["admin"])
    for ident in (local.id, "usr_missing", "..", "%2e%2e"):
        status, body = call("GET", "/Users/" + ident)
        assert status == 404 and is_error(body, 404)
    # A local account cannot be changed or removed through SCIM either.
    assert call("PUT", "/Users/" + local.id, user_payload("local-admin", active=False))[0] == 404
    assert call("PATCH", "/Users/" + local.id, patch(
        {"op": "replace", "value": {"active": False}}))[0] == 404
    assert call("DELETE", "/Users/" + local.id)[0] == 404
    assert store.get("users", local.id).body["active"] is True


# --- Users: list, filter, pagination ---------------------------------------------------------

def test_list_users_with_filter(call, auth):
    for name in ("alice@example.com", "bob@example.com", "carol@example.com"):
        make_user(call, name)
    auth.create_user("local-admin", PASSWORD, roles=["admin"])
    status, body = call("GET", "/Users")
    assert status == 200 and body["schemas"] == [LIST]
    assert body["totalResults"] == 3 and body["startIndex"] == 1 and body["itemsPerPage"] == 3
    assert [item["userName"] for item in body["Resources"]] == [
        "alice@example.com", "bob@example.com", "carol@example.com"]

    def names(text):
        return [item["userName"] for item in
                call("GET", "/Users", query={"filter": text}, expect=200)[1]["Resources"]]

    assert names('userName eq "bob@example.com"') == ["bob@example.com"]
    assert names('userName eq "BOB@example.com"') == ["bob@example.com"]   # not case exact
    assert names('userName eq "nobody@example.com"') == []
    assert names('userName eq "local-admin"') == []
    assert names('externalId eq "okta-carol@example.com"') == ["carol@example.com"]
    assert names('userName sw "a"') == ["alice@example.com"]
    assert names('userName co "aro"') == ["carol@example.com"]
    assert names('userName ew "example.com" and not (userName sw "b")') == [
        "alice@example.com", "carol@example.com"]
    assert names('userName eq "alice@example.com" or userName eq "bob@example.com"') == [
        "alice@example.com", "bob@example.com"]
    assert names('emails.value eq "carol@example.com"') == ["carol@example.com"]
    assert names('emails[type eq "work" and value co "bob"]') == ["bob@example.com"]
    assert names('name.familyName eq "Example" and active eq true') == [
        "alice@example.com", "bob@example.com", "carol@example.com"]
    assert names("externalId pr") == ["alice@example.com", "bob@example.com", "carol@example.com"]
    assert names('userName ne "alice@example.com"') == ["bob@example.com", "carol@example.com"]
    assert names('userName eq "a\\"b"') == []
    # A query string parser may hand over lists.
    assert call("GET", "/Users", query={"filter": ['userName eq "bob@example.com"'],
                                        "count": ["1"]})[1]["totalResults"] == 1


@pytest.mark.parametrize("text", [
    "userName", "userName eq", 'userName eq bob', 'eq "bob"', 'userName xx "bob"',
    '(userName eq "bob"', 'userName eq "bob" and', 'userName eq "bob', "not userName pr",
    'password eq "x"', 'meta..x eq "y"', 'userName eq "a" extra', "x" * 5000,
])
def test_bad_filters_get_an_invalid_filter_error(call, text):
    status, body = call("GET", "/Users", query={"filter": text})
    assert status == 400 and is_error(body, 400, "invalidFilter"), text


def test_list_pagination(call):
    for number in range(7):
        make_user(call, "user%d@example.com" % number)
    seen, start = [], 1
    while True:
        body = call("GET", "/Users", query={"startIndex": str(start), "count": "3"},
                    expect=200)[1]
        assert body["totalResults"] == 7 and body["startIndex"] == start
        assert body["itemsPerPage"] == len(body["Resources"]) <= 3
        if not body["Resources"]:
            break
        seen.extend(item["userName"] for item in body["Resources"])
        start += len(body["Resources"])
    assert seen == ["user%d@example.com" % number for number in range(7)]
    empty = call("GET", "/Users", query={"count": 0})[1]
    assert empty["totalResults"] == 7 and empty["Resources"] == [] and empty["itemsPerPage"] == 0
    assert call("GET", "/Users", query={"startIndex": -5, "count": 2})[1]["startIndex"] == 1
    assert len(call("GET", "/Users", query={"count": 100000})[1]["Resources"]) == 7
    for bad in ({"count": "many"}, {"startIndex": "x"}, {"count": None}):
        status, body = call("GET", "/Users", query=bad)
        assert status == 400 and is_error(body, 400, "invalidValue")


def test_list_is_capped_at_the_advertised_maximum(call, auth):
    for number in range(205):
        auth.create_user("bulk%03d@example.com" % number, source="scim")
    body = call("GET", "/Users", query={"count": 1000})[1]
    assert body["totalResults"] == 205 and body["itemsPerPage"] == 200
    assert call("GET", "/ServiceProviderConfig")[1]["filter"]["maxResults"] == 200


# --- Users: replace ----------------------------------------------------------------------------

def test_replace_user(call, store):
    made = make_user(call)
    replacement = {"schemas": [USER], "userName": "alice.new@example.com",
                   "displayName": "Alice N.", "emails": [{"value": "second@example.com"},
                                                        {"value": "first@example.com",
                                                         "primary": True}]}
    status, body = call("PUT", "/Users/" + made["id"], replacement)
    assert status == 200 and body["id"] == made["id"]
    assert body["userName"] == "alice.new@example.com" and body["displayName"] == "Alice N."
    assert body["emails"][0]["value"] == "first@example.com"
    assert "externalId" not in body                           # left out, so cleared
    assert body["meta"]["version"] == 'W/"2"'
    assert store.get("users", made["id"]).body["username"] == "alice.new@example.com"
    make_user(call, "bob@example.com")
    status, body = call("PUT", "/Users/" + made["id"], user_payload("bob@example.com"))
    assert status == 409 and is_error(body, 409, "uniqueness")
    status, body = call("PUT", "/Users/" + made["id"], {"schemas": [USER]})
    assert status == 400 and is_error(body, 400, "invalidValue")
    assert call("PUT", "/Users/usr_missing", user_payload("x@example.com"))[0] == 404


# --- Users: patch ---------------------------------------------------------------------------------

def test_patch_user_add_replace_remove(call, store):
    made = make_user(call)
    path = "/Users/" + made["id"]
    body = call("PATCH", path, patch(
        {"op": "replace", "path": "displayName", "value": "Alice E."},
        {"op": "Replace", "path": "name.givenName", "value": "Alicia"},
        {"op": "add", "path": "emails", "value": [{"value": "alt@example.com", "type": "home"}]},
        {"op": "add", "path": "roles", "value": [{"value": "analyst"}]}), expect=200)[1]
    assert body["displayName"] == "Alice E." and body["name"]["givenName"] == "Alicia"
    assert body["roles"] == [{"value": "analyst"}]
    assert body["emails"][0]["value"] == "alice@example.com"     # the primary one is kept
    assert body["meta"]["version"] == 'W/"2"'

    body = call("PATCH", path, patch(
        {"op": "replace", "path": 'emails[type eq "work"].value', "value": "new@example.com"},
        {"op": "remove", "path": "externalId"},
        {"op": "remove", "path": 'roles[value eq "analyst"]'}), expect=200)[1]
    assert body["emails"][0]["value"] == "new@example.com"
    assert "externalId" not in body and body["roles"] == []

    # No path: the value is an object of attributes (the form Okta uses).
    body = call("PATCH", path, patch(
        {"op": "replace", "value": {"userName": "alice2@example.com", "name.familyName": "E",
                                    "urn:ietf:params:scim:schemas:core:2.0:User:displayName":
                                        "A. E."}}), expect=200)[1]
    assert body["userName"] == "alice2@example.com" and body["displayName"] == "A. E."
    assert body["name"]["familyName"] == "E"
    assert store.get("users", made["id"]).body["username"] == "alice2@example.com"
    # Lower-case `operations` is tolerated.
    assert call("PATCH", path, {"schemas": [PATCH], "operations": [
        {"op": "replace", "path": "displayName", "value": "Again"}]})[1]["displayName"] == "Again"


@pytest.mark.parametrize("payload, scim_type", [
    ({"schemas": [PATCH]}, "invalidSyntax"),
    ({"schemas": [PATCH], "Operations": []}, "invalidSyntax"),
    ({"schemas": [PATCH], "Operations": "replace"}, "invalidSyntax"),
    (patch({"path": "displayName", "value": "x"}), "invalidSyntax"),
    (patch({"op": "move", "path": "displayName", "value": "x"}), "invalidSyntax"),
    (patch("replace"), "invalidSyntax"),
    (patch({"op": "remove"}), "noTarget"),
    (patch({"op": "replace", "value": "just text"}), "invalidValue"),
    (patch({"op": "replace", "path": "", "value": "x"}), "invalidPath"),
    (patch({"op": "replace", "path": "emails[type eq].value", "value": "x"}), "invalidPath"),
    (patch({"op": "replace", "path": "[x]", "value": "x"}), "invalidPath"),
    (patch({"op": "replace", "path": 'emails[type eq "fax"].value', "value": "x"}), "noTarget"),
    (patch({"op": "replace", "path": "active", "value": "sometimes"}), "invalidValue"),
    (patch({"op": "remove", "path": "userName"}), "invalidValue"),
    (patch({"op": "replace", "path": "userName", "value": ""}), "invalidValue"),
    (patch({"op": "add", "path": "roles", "value": ["admin"]}), "invalidValue"),
    (None, "invalidSyntax"),
])
def test_bad_patches_are_refused_and_change_nothing(call, store, payload, scim_type):
    made = make_user(call)
    status, body = call("PATCH", "/Users/" + made["id"], payload)
    assert status == 400 and is_error(body, 400, scim_type)
    assert call("GET", "/Users/" + made["id"])[1] == made
    assert store.get("users", made["id"]).version == 1


def test_patch_is_all_or_nothing(call):
    made = make_user(call)
    status, _ = call("PATCH", "/Users/" + made["id"], patch(
        {"op": "replace", "path": "displayName", "value": "Changed"},
        {"op": "replace", "path": "active", "value": "sometimes"}))
    assert status == 400
    assert call("GET", "/Users/" + made["id"])[1]["displayName"] == "Alice Example"


# --- deprovisioning --------------------------------------------------------------------------------

def give_access(auth, user_id):
    """A session and two API keys for a SCIM-provisioned user."""
    auth.set_roles(user_id, ["analyst"])
    session_token, _ = auth.sessions.create(user_id, "sso")
    key, _ = auth.keys.create(user_id, "automation")
    auth.keys.create(user_id, "second")
    principal = auth.authenticate(session_token=session_token)
    assert auth.authenticate(authorization="Bearer " + key).user_id == user_id
    return session_token, key, principal


@pytest.mark.parametrize("operation", [
    {"op": "replace", "path": "active", "value": False},
    {"op": "replace", "value": {"active": False}},
    {"op": "Replace", "path": "active", "value": "False"},          # Entra ID sends text
    {"op": "replace", "value": {"active": "false"}},
    {"op": "add", "path": "active", "value": False},
])
def test_patch_active_false_deprovisions_and_revokes_sessions_and_keys(call, auth, store,
                                                                       operation):
    made = make_user(call)
    other = make_user(call, "bob@example.com")
    session_token, key, principal = give_access(auth, made["id"])
    bob_token, bob_key, _ = give_access(auth, other["id"])

    status, body = call("PATCH", "/Users/" + made["id"], patch(operation))
    assert status == 200 and body["active"] is False
    assert store.get("users", made["id"]).body["active"] is False
    assert store.count("sessions", {"user_id": made["id"]}) == 0
    assert store.count("api_keys", {"user_id": made["id"]}) == 0
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=session_token)
    with pytest.raises(Unauthenticated):
        auth.authenticate(authorization="Bearer " + key)
    assert not auth.access.allowed(principal, "query:run")      # the old principal is dead too
    # Nobody else is affected.
    assert auth.authenticate(session_token=bob_token).user_id == other["id"]
    assert auth.authenticate(authorization="Bearer " + bob_key).user_id == other["id"]


def test_put_active_false_deprovisions_too_and_reactivation_does_not_bring_access_back(
        call, auth, store):
    made = make_user(call)
    session_token, key, _ = give_access(auth, made["id"])
    status, body = call("PUT", "/Users/" + made["id"], user_payload(active=False))
    assert status == 200 and body["active"] is False
    assert store.count("sessions") == 0 and store.count("api_keys") == 0
    with pytest.raises(Unauthenticated):                        # no new session either
        auth.sessions.create(made["id"], "sso")
    status, body = call("PATCH", "/Users/" + made["id"], patch(
        {"op": "replace", "path": "active", "value": True}))
    assert status == 200 and body["active"] is True
    for credential in ({"session_token": session_token}, {"authorization": "Bearer " + key}):
        with pytest.raises(Unauthenticated):
            auth.authenticate(**credential)
    assert store.count("sessions", {"user_id": made["id"]}) == 0


def test_deprovisioning_is_audited_with_the_scim_token_as_actor(call, auth, store):
    made = make_user(call)
    give_access(auth, made["id"])
    store.ack_audit([event["id"] for event in store.drain_audit()])
    call("PATCH", "/Users/" + made["id"], patch({"op": "replace", "path": "active",
                                                  "value": False}), expect=200)
    events = store.drain_audit()
    actions = sorted(event["action"] for event in events)
    assert actions == ["api_key.delete", "api_key.delete", "session.delete", "user.update"]
    for event in events:
        assert event["actor"]["type"] == "scim" and event["actor"]["name"] == "okta"
    update = [event for event in events if event["action"] == "user.update"][0]
    assert update["changed"] == ["active"]
    assert update["before"]["active"] is True and update["after"]["active"] is False


def test_delete_user(call, auth, store):
    made = make_user(call)
    group = call("POST", "/Groups", {"schemas": [GROUP], "displayName": "secops",
                                     "members": [{"value": made["id"]}]}, expect=201)[1]
    session_token, key, _ = give_access(auth, made["id"])
    status, body = call("DELETE", "/Users/" + made["id"])
    assert status == 204 and body is None
    assert call("GET", "/Users/" + made["id"])[0] == 404
    assert call("DELETE", "/Users/" + made["id"])[0] == 404
    assert store.find("users", made["id"]) is None
    assert store.count("sessions") == 0 and store.count("api_keys") == 0
    assert call("GET", "/Groups/" + group["id"])[1]["members"] == []
    for credential in ({"session_token": session_token}, {"authorization": "Bearer " + key}):
        with pytest.raises(Unauthenticated):
            auth.authenticate(**credential)
    assert make_user(call)["id"] != made["id"]                  # the name is free again


# --- roles sent by the provider ------------------------------------------------------------------

def test_scim_roles_grant_nothing_until_an_administrator_maps_them(call, auth, store):
    made = make_user(call, roles=[{"value": "admin"}, {"value": "soc", "primary": True},
                                  {"value": "soc"}])
    assert made["roles"] == [{"value": "admin"}, {"value": "soc"}]
    principal = auth.authenticate(session_token=auth.sessions.create(made["id"], "sso")[0])
    assert auth.access.role_names(principal) == []              # "admin" is not taken at its word
    assert auth.access.permissions(principal) == []
    store.set_setting("scim", {"role_map": {"soc": "analyst"}})
    assert auth.access.role_names(principal) == ["analyst"]
    store.create("roles", {"name": "scim:admin", "permissions": ["audit:read"]})
    assert auth.access.role_names(principal) == ["scim:admin", "analyst"]
    assert not auth.access.allowed(principal, "users:manage")
    call("PATCH", "/Users/" + made["id"], patch({"op": "replace", "path": "roles", "value": []}),
         expect=200)
    assert auth.access.role_names(principal) == []


# --- Groups ----------------------------------------------------------------------------------------

def test_group_lifecycle(call, auth, store):
    alice, bob, carol = (make_user(call, name) for name in (
        "alice@example.com", "bob@example.com", "carol@example.com"))
    status, group = call("POST", "/Groups", {
        "schemas": [GROUP], "displayName": "secops", "externalId": "okta-g1",
        "members": [{"value": alice["id"]}, {"value": bob["id"]}, {"value": alice["id"]}]})
    assert status == 201 and group["schemas"] == [GROUP] and group["displayName"] == "secops"
    assert group["externalId"] == "okta-g1" and group["meta"]["resourceType"] == "Group"
    assert group["meta"]["location"] == "/scim/v2/Groups/" + group["id"]
    assert group["members"] == [
        {"value": alice["id"], "type": "User", "display": "alice@example.com",
         "$ref": "/scim/v2/Users/" + alice["id"]},
        {"value": bob["id"], "type": "User", "display": "bob@example.com",
         "$ref": "/scim/v2/Users/" + bob["id"]}]
    path = "/Groups/" + group["id"]
    assert call("GET", path)[1] == group
    assert call("GET", "/Users/" + alice["id"])[1]["groups"] == [
        {"value": group["id"], "display": "secops", "$ref": "/scim/v2/Groups/" + group["id"]}]

    def members(body):
        return [item["value"] for item in body["members"]]

    # PATCH add, remove by filter, remove by value list, replace name.
    body = call("PATCH", path, patch({"op": "add", "path": "members",
                                      "value": [{"value": carol["id"]}, {"value": bob["id"]}]}),
                expect=200)[1]
    assert members(body) == [alice["id"], bob["id"], carol["id"]]
    body = call("PATCH", path, patch({"op": "remove",
                                      "path": 'members[value eq "%s"]' % bob["id"]}),
                expect=200)[1]
    assert members(body) == [alice["id"], carol["id"]]
    body = call("PATCH", path, patch({"op": "Remove", "path": "members",
                                      "value": [{"value": carol["id"]}]}), expect=200)[1]
    assert members(body) == [alice["id"]]
    body = call("PATCH", path, patch({"op": "replace", "value": {"displayName": "sec-ops"}},
                                     {"op": "add", "value": {"members": [{"value": bob["id"]}]}}),
                expect=200)[1]
    assert body["displayName"] == "sec-ops" and members(body) == [alice["id"], bob["id"]]
    body = call("PATCH", path, patch({"op": "replace", "path": "members",
                                      "value": [{"value": carol["id"]}]}), expect=200)[1]
    assert members(body) == [carol["id"]]
    body = call("PATCH", path, patch({"op": "remove", "path": "members"}), expect=200)[1]
    assert members(body) == []

    # PUT replaces the whole group.
    body = call("PUT", path, {"schemas": [GROUP], "displayName": "secops",
                              "members": [{"value": bob["id"]}]}, expect=200)[1]
    assert members(body) == [bob["id"]] and "externalId" not in body

    # Roles are given to the group in Trailgrep and reach its members.
    store.patch("groups", group["id"], {"roles": ["analyst"]})
    bob_principal = auth.authenticate(session_token=auth.sessions.create(bob["id"], "sso")[0])
    assert auth.access.role_names(bob_principal) == ["analyst"]
    call("PUT", path, {"schemas": [GROUP], "displayName": "secops", "members": []}, expect=200)
    assert auth.access.role_names(bob_principal) == []
    assert store.get("groups", group["id"]).body["roles"] == ["analyst"]   # SCIM keeps them

    assert call("DELETE", path) == (204, None)
    assert call("GET", path)[0] == 404 and call("DELETE", path)[0] == 404


def test_group_listing_filter_and_errors(call, auth, store):
    alice = make_user(call)
    local = auth.create_user("local-admin", PASSWORD, roles=["admin"])
    store.create("groups", {"name": "local-group", "members": [local.id], "roles": ["admin"]})
    for name in ("secops", "detection", "it"):
        call("POST", "/Groups", {"schemas": [GROUP], "displayName": name}, expect=201)
    body = call("GET", "/Groups", expect=200)[1]
    assert body["totalResults"] == 3                              # the local group is not listed
    assert [item["displayName"] for item in body["Resources"]] == ["secops", "detection", "it"]
    found = call("GET", "/Groups", query={"filter": 'displayName eq "Detection"'})[1]
    assert found["totalResults"] == 1 and found["Resources"][0]["displayName"] == "detection"
    paged = call("GET", "/Groups", query={"startIndex": 2, "count": 1})[1]
    assert [item["displayName"] for item in paged["Resources"]] == ["detection"]
    member_filter = 'members[value eq "%s"]' % alice["id"]
    assert call("GET", "/Groups", query={"filter": member_filter})[1]["totalResults"] == 0

    status, body = call("POST", "/Groups", {"schemas": [GROUP], "displayName": "secops"})
    assert status == 409 and is_error(body, 409, "uniqueness")
    for payload in ({"schemas": [GROUP]}, {"displayName": ""},
                    {"displayName": "x", "members": "everyone"},
                    {"displayName": "x", "members": ["usr_1"]},
                    {"displayName": "x", "members": [{"value": "usr_missing"}]},
                    {"displayName": "x", "members": [{"value": local.id}]},
                    {"displayName": "x", "externalId": 5}):
        status, body = call("POST", "/Groups", payload)
        assert status == 400 and is_error(body, 400, "invalidValue"), payload
    local_group = store.get_by_unique("groups", "local-group")
    for method in ("GET", "PUT", "PATCH", "DELETE"):
        assert call(method, "/Groups/" + local_group.id,
                    {"displayName": "x", "Operations": [{"op": "remove", "path": "members"}]}
                    )[0] == 404
    assert store.get("groups", local_group.id).body["members"] == [local.id]


# --- discovery endpoints ---------------------------------------------------------------------------

def test_service_provider_config(call):
    status, body = call("GET", "/ServiceProviderConfig")
    assert status == 200
    assert body["schemas"] == ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"]
    assert body["patch"] == {"supported": True} and body["filter"]["supported"] is True
    for feature in ("bulk", "changePassword", "sort", "etag"):
        assert body[feature]["supported"] is False
    assert body["authenticationSchemes"][0]["type"] == "oauthbearertoken"


def test_schemas(call):
    status, body = call("GET", "/Schemas")
    assert status == 200 and body["schemas"] == [LIST] and body["totalResults"] == 2
    assert [item["id"] for item in body["Resources"]] == [USER, GROUP]
    user = call("GET", "/Schemas/" + USER, expect=200)[1]
    names = {attribute["name"] for attribute in user["attributes"]}
    assert {"userName", "active", "emails", "roles", "externalId", "name", "groups"} <= names
    assert "password" not in names
    for attribute in user["attributes"]:
        assert {"name", "type", "multiValued", "required", "mutability", "returned",
                "uniqueness"} <= set(attribute)
    assert call("GET", "/Schemas/" + GROUP, expect=200)[1]["name"] == "Group"
    status, body = call("GET", "/Schemas/urn:nope")
    assert status == 404 and is_error(body, 404)


def test_resource_types(call):
    status, body = call("GET", "/ResourceTypes")
    assert status == 200 and body["totalResults"] == 2
    assert [(item["id"], item["endpoint"], item["schema"]) for item in body["Resources"]] == [
        ("User", "/Users", USER), ("Group", "/Groups", GROUP)]
    assert call("GET", "/ResourceTypes/User", expect=200)[1]["name"] == "User"
    assert call("GET", "/ResourceTypes/Group", expect=200)[1]["endpoint"] == "/Groups"
    assert call("GET", "/ResourceTypes/Device")[0] == 404


# --- routing and robustness ------------------------------------------------------------------------

def test_paths_methods_and_unknown_endpoints(call):
    made = make_user(call)
    for path in ("/Users", "Users", "/scim/v2/Users", "scim/v2/Users/", "/users", "/USERS"):
        assert call("GET", path)[0] == 200, path
    assert call("get", "/Users/" + made["id"])[0] == 200
    for method, path, status in (
            ("GET", "/", 404), ("GET", "", 404), ("GET", "/Me", 404), ("GET", "/Bulk", 404),
            ("POST", "/Bulk", 404), ("GET", "/Users/a/b", 404), ("GET", "/.search", 404),
            ("DELETE", "/Users", 405), ("PUT", "/Users", 405), ("PATCH", "/Groups", 405),
            ("POST", "/Users/" + made["id"], 405), ("TRACE", "/Users/" + made["id"], 405),
            ("POST", "/ServiceProviderConfig", 405), ("DELETE", "/Schemas", 405),
            ("PUT", "/ResourceTypes/User", 405)):
        got, body = call(method, path, {"x": 1})
        assert got == status and is_error(body, status), (method, path)


def test_handle_scim_never_raises(scim, token):
    for method in ("GET", "POST", "PUT", "PATCH", "DELETE", None, 5):
        for path in ("/Users", "/Users/x", "/Groups", "/Groups/x", None, 5, "/Schemas/x"):
            for body in (None, {}, [], "x", {"Operations": [{"op": "add", "path": "x[",
                                                            "value": None}]},
                         {"userName": {"a": 1}}, {"displayName": ["x"]}):
                status, payload = scim.handle_scim(method, path, {"filter": "(", "count": "x"},
                                                   body, token)
                assert 200 <= status < 500
                assert payload is None or isinstance(payload, dict)


def test_module_level_function_and_custom_base_url(auth, token):
    status, body = scim_module.handle_scim(auth, "GET", "/ResourceTypes", {}, None, token)
    assert status == 200 and body["totalResults"] == 2
    hosted = Scim(auth, "https://trailgrep.example.com/scim/v2/")
    made = hosted.handle_scim("POST", "/Users", {}, user_payload(), token)[1]
    assert made["meta"]["location"] == "https://trailgrep.example.com/scim/v2/Users/" + made["id"]
