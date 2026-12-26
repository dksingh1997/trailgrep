"""Administration routes through `App.handle`: users, roles, API keys, settings, single
sign-on connections, SCIM tokens, sessions, the audit log and usage."""

import os
import sys

import pytest
from server_testlib import (ADMIN, PASSWORD, Client, audit_events, error_code, error_message,
                            header, headers_named)

# --------------------------------------------------------------------------- users


def test_create_list_and_read_users(app, admin):
    made = admin.post("/v1/users", {"username": "ann@example.com", "password": PASSWORD,
                                    "roles": ["analyst"], "name": "Ann Example"})
    assert made.status == 201
    user = made.json_body()
    assert header(made, "location") == "/v1/users/%s" % user["id"]
    assert user["name"] == "Ann Example" and user["roles"] == ["analyst"]
    assert user["status"] == "active" and user["auth"] == "password"
    assert user["invite_sent"] is False
    assert "password" not in str(made.json_body()).replace("'auth': 'password'", "")

    listed = admin.get("/v1/users").json_body()
    assert listed["total"] == 2 and listed["next"] is None
    assert [item["username"] for item in listed["items"]] == [ADMIN, "ann@example.com"]
    assert admin.get("/v1/users/%s" % user["id"]).json_body()["username"] == "ann@example.com"


def test_user_lists_page_with_a_cursor(admin):
    for number in range(3):
        admin.post("/v1/users", {"username": "u%d@example.com" % number, "roles": []})
    first = admin.get("/v1/users?limit=2").json_body()
    assert len(first["items"]) == 2 and first["total"] == 4 and first["next"]
    second = admin.get("/v1/users?limit=2&cursor=%s" % first["next"]).json_body()
    assert len(second["items"]) == 2 and second["next"] is None
    names = [item["username"] for item in first["items"] + second["items"]]
    assert len(set(names)) == 4
    assert admin.get("/v1/users?limit=0").status == 400


def test_a_user_without_a_password_is_invited_and_cannot_sign_in(app, admin):
    made = admin.post("/v1/users", {"username": "sso@example.com", "roles": ["reader"]})
    assert made.json_body()["status"] == "invited" and made.json_body()["auth"] == "none"
    assert Client(app).login("sso@example.com").status == 401


@pytest.mark.parametrize("body, status, code", [
    ({"username": "root@example.com", "password": PASSWORD}, 409, "duplicate"),
    ({"username": "x@example.com", "roles": ["nope"]}, 400, "invalid_resource"),
    ({"username": "x@example.com", "password": "abc"}, 400, "weak_password"),
    ({"password": PASSWORD}, 400, "invalid_request"),
])
def test_user_creation_refusals(app, admin, body, status, code):
    refused = admin.post("/v1/users", body)
    assert refused.status == status and error_code(refused) == code
    assert app.store.count("users") == 1


def test_update_a_user(app, admin, member):
    ann = member("ann@example.com", "analyst")
    changed = admin.patch("/v1/users/%s" % ann.user_id, {
        "roles": ["reader"], "name": "Ann A", "email": "ann@example.com"})
    assert changed.status == 200
    assert changed.json_body()["roles"] == ["reader"] and changed.json_body()["name"] == "Ann A"
    assert ann.get("/v1/users").status == 403          # the reader role applies at once
    refused = admin.patch("/v1/users/%s" % ann.user_id, {"username": "other"})
    assert refused.status == 400 and "cannot be changed here" in error_message(refused)


def test_a_new_password_ends_the_users_other_sessions(app, admin, member):
    ann = member("ann@example.com", "analyst")
    changed = admin.patch("/v1/users/%s" % ann.user_id, {"password": "another-Long-pass-77"})
    assert changed.status == 200
    assert ann.get("/v1/me").status == 401
    assert Client(app).login("ann@example.com", "another-Long-pass-77").status == 200
    assert Client(app).login("ann@example.com", PASSWORD).status == 401


def test_disable_and_enable_a_user(app, admin, member):
    ann = member("ann@example.com", "analyst")
    off = admin.patch("/v1/users/%s" % ann.user_id, {"status": "disabled"})
    assert off.json_body()["status"] == "disabled"
    assert Client(app).login("ann@example.com").status == 401
    on = admin.patch("/v1/users/%s" % ann.user_id, {"active": True})
    assert on.json_body()["status"] == "active"
    assert Client(app).login("ann@example.com").status == 200


def test_the_last_admin_cannot_be_locked_out(app, admin, member):
    me = admin.get("/v1/me").json_body()["user"]["id"]
    for change, code in (({"active": False}, "self_change"), ({"roles": ["reader"]},
                                                              "last_admin")):
        refused = admin.patch("/v1/users/%s" % me, change)
        assert refused.status == 409 and error_code(refused) == code
    assert admin.delete("/v1/users/%s" % me).status == 409
    assert admin.get("/v1/me").json_body()["roles"] == [{"id": "admin", "name": "admin"}]

    second = member("sam@example.com", "admin")
    assert second.patch("/v1/users/%s" % me, {"roles": ["reader"]}).status == 200
    refused = second.patch("/v1/users/%s" % second.user_id, {"roles": []})
    assert refused.status == 409 and error_code(refused) == "last_admin"


def test_delete_a_user_ends_their_sessions_and_keys(app, admin, member):
    ann = member("ann@example.com", "analyst")
    key = ann.post("/v1/api-keys", {"name": "mine"}).json_body()["key"]
    gone = admin.delete("/v1/users/%s" % ann.user_id)
    assert gone.status == 200 and gone.json_body() == {"deleted": True, "id": ann.user_id}
    assert ann.get("/v1/me").status == 401
    assert Client(app, key=key).get("/v1/me").status == 401
    assert admin.delete("/v1/users/%s" % ann.user_id).status == 404


def test_user_routes_refuse_a_reader(member):
    reader = member("rita@example.com", "reader")
    assert reader.get("/v1/users").status == 403
    assert reader.delete("/v1/users/usr_x").status == 403


# --------------------------------------------------------------------------- roles


def test_roles_list_the_built_ins_and_count_users(admin, member):
    member("ann@example.com", "analyst")
    roles = {role["name"]: role for role in admin.get("/v1/roles").json_body()["items"]}
    assert roles["admin"]["builtin"] is True and roles["admin"]["user_count"] == 1
    assert roles["analyst"]["user_count"] == 1 and roles["reader"]["user_count"] == 0
    assert set(roles["analyst"]["data_scope"]) == {"indexes", "restriction_filter",
                                                   "masked_fields"}


def test_create_read_update_and_delete_a_role(admin):
    made = admin.post("/v1/roles", {
        "name": "soc-emea", "description": "EMEA analysts", "permissions": ["query:run"],
        "data_scope": {"indexes": ["emea-*"], "restriction_filter": "region=emea",
                       "masked_fields": ["user.email"]}})
    assert made.status == 201
    role = made.json_body()
    assert role["id"] == "soc-emea" and role["builtin"] is False
    assert role["data_scope"] == {"indexes": ["emea-*"], "restriction_filter": "region=emea",
                                  "masked_fields": ["user.email"]}
    assert admin.get("/v1/roles/soc-emea").json_body()["description"] == "EMEA analysts"

    changed = admin.put("/v1/roles/soc-emea", {"permissions": ["query:run", "alerts:read"],
                                               "indexes": ["emea-*", "global"]})
    assert changed.status == 200
    assert changed.json_body()["permissions"] == ["query:run", "alerts:read"]
    assert changed.json_body()["data_scope"]["restriction_filter"] is None
    assert admin.delete("/v1/roles/soc-emea").json_body() == {"deleted": True,
                                                              "id": "soc-emea"}
    assert admin.get("/v1/roles/soc-emea").status == 404


@pytest.mark.parametrize("body, field", [
    ({"name": "r1", "permissions": ["nope:do"]}, "permissions"),
    ({"name": "r1", "permissions": [], "restriction_filter": "a=("}, "restriction_filter"),
])
def test_a_role_is_validated(admin, body, field):
    refused = admin.post("/v1/roles", body)
    assert refused.status == 400 and refused.json_body()["error"]["field"] == field


@pytest.mark.parametrize("body, field, hint", [
    ({"name": "r1", "permissions": ["query:run"],
      "data_scope": {"indexes": ["a-*"], "filter": "region=emea"}},
     "data_scope.filter", "restriction_filter"),
    ({"name": "r1", "permissions": ["query:run"], "indexes": ["a-*"], "mask": ["user.email"]},
     "mask", "masked_fields"),
    ({"name": "r1", "permissions": ["query:run"], "index": ["a-*"]}, "index", "indexes"),
    ({"name": "r1", "permissions": ["query:run"], "colour": "red"}, "colour", "permissions"),
    ({"name": "r1", "permissions": ["query:run"], "data_scope": ["a-*"]}, "data_scope",
     "object"),
    ({"name": "r1", "permissions": ["query:run"], "restriction_filter": "a=1",
      "data_scope": {"restriction_filter": "a=2"}}, "restriction_filter", "twice"),
])
def test_a_role_with_a_field_that_is_not_one_is_refused_and_not_saved(admin, body, field,
                                                                      hint):
    """A misspelt scope key once made a role that limited less than its author asked for."""
    refused = admin.post("/v1/roles", body)
    error = refused.json_body()["error"]
    assert refused.status == 400 and error["code"] == "invalid_role"
    assert error["field"] == field and hint in error["message"]
    assert admin.get("/v1/roles/r1").status == 404


def test_a_role_change_with_an_unknown_field_leaves_the_role_as_it_was(admin):
    admin.post("/v1/roles", {"name": "r2", "permissions": ["query:run"], "indexes": ["a-*"],
                             "restriction_filter": "region=emea"})
    refused = admin.put("/v1/roles/r2", {"permissions": ["query:run"], "indexes": ["*"],
                                         "data_scope": {"filter": "region=apac"}})
    assert refused.status == 400 and refused.json_body()["error"]["field"] == "data_scope.filter"
    kept = admin.get("/v1/roles/r2").json_body()
    assert kept["indexes"] == ["a-*"] and kept["restriction_filter"] == "region=emea"


def test_a_role_read_and_sent_back_as_it_is_is_accepted(admin):
    admin.post("/v1/roles", {"name": "r3", "permissions": ["query:run"], "indexes": ["a-*"],
                             "restriction_filter": "region=emea",
                             "masked_fields": ["user.email"]})
    read = admin.get("/v1/roles/r3").json_body()
    saved = admin.put("/v1/roles/r3", read)
    assert saved.status == 200
    for key in ("permissions", "data_scope", "indexes", "restriction_filter", "masked_fields"):
        assert saved.json_body()[key] == read[key]


@pytest.mark.parametrize("path, body, field, hint", [
    ("/v1/api-keys", {"name": "ci", "role": ["reader"]}, "role", "roles"),
    ("/v1/api-keys", {"name": "ci", "expires": "2030-01-01T00:00:00Z"}, "expires",
     "expires_at"),
    ("/v1/api-keys", {"name": "ci", "ttl_days": 7}, "ttl_days", "expires_in_days"),
    ("/v1/users", {"username": "zed@example.com", "role": ["reader"]}, "role", "roles"),
    ("/v1/scim-tokens", {"name": "okta", "expires": 30}, "expires", "expires_in_days"),
])
def test_a_misspelt_field_on_a_user_key_or_token_is_refused(admin, path, body, field, hint):
    """`role` for `roles` once made a key that carried every role its owner holds, and
    `expires` for `expires_at` one that never expired."""
    before = len(admin.get(path).json_body()["items"])
    refused = admin.post(path, body)
    error = refused.json_body()["error"]
    assert refused.status == 400 and error["code"] == "unknown_field"
    assert error["field"] == field and hint in error["message"]
    assert len(admin.get(path).json_body()["items"]) == before


def test_built_in_roles_cannot_be_changed_or_deleted(admin):
    for response in (admin.put("/v1/roles/admin", {"permissions": []}),
                     admin.delete("/v1/roles/analyst")):
        assert response.status == 409 and error_code(response) == "builtin_role"
    assert admin.post("/v1/roles", {"name": "admin", "permissions": []}).status in (400, 409)


def test_a_role_in_use_cannot_be_deleted(admin, member):
    admin.post("/v1/roles", {"name": "r1", "permissions": ["query:run"]})
    member("bob@example.com", "r1")
    refused = admin.delete("/v1/roles/r1")
    assert refused.status == 409 and error_code(refused) == "role_in_use"
    assert "bob@example.com" in error_message(refused)


# --------------------------------------------------------------------------- API keys


def test_everyone_manages_their_own_keys_and_only_their_own(app, admin, member):
    bob = member("bob@example.com", "reader")
    mine = bob.post("/v1/api-keys", {"name": "mine", "expires_in_days": 3})
    assert mine.status == 201 and mine.json_body()["roles"] == ["reader"]
    assert mine.json_body()["expires_at"].startswith("2026-12-27")
    root_key = admin.post("/v1/api-keys", {"name": "root"}).json_body()

    assert [item["name"] for item in bob.get("/v1/api-keys").json_body()["items"]] == ["mine"]
    assert admin.get("/v1/api-keys").json_body()["total"] == 2
    root_id = admin.get("/v1/me").json_body()["user"]["id"]
    for refused in (bob.post("/v1/api-keys", {"name": "x", "user_id": root_id}),
                    bob.delete("/v1/api-keys/%s" % root_key["id"]),
                    bob.post("/v1/api-keys", {"name": "esc", "roles": ["admin"]})):
        assert refused.status in (400, 403)
    assert Client(app, key=root_key["key"]).get("/v1/me").status == 200
    assert bob.delete("/v1/api-keys/%s" % mine.json_body()["id"]).status == 200
    assert bob.post("/v1/api-keys", {}).status == 400


def test_an_admin_can_make_a_key_for_another_user(app, admin, member):
    bob = member("bob@example.com", "reader")
    made = admin.post("/v1/api-keys", {"name": "for bob", "user_id": bob.user_id})
    assert made.status == 201 and made.json_body()["owner"] == "bob@example.com"
    me = Client(app, key=made.json_body()["key"]).get("/v1/me").json_body()
    assert me["user"]["username"] == "bob@example.com"
    assert me["roles"] == [{"id": "reader", "name": "reader"}]


def test_the_key_secret_is_never_stored_or_audited(app, admin):
    key = admin.post("/v1/api-keys", {"name": "ci"}).json_body()["key"]
    assert key not in str(audit_events(app))
    assert key not in str([record.body for record in app.store.list_all("api_keys")])


# --------------------------------------------------------------------------- settings


def test_settings_are_set_read_listed_and_deleted(admin):
    put = admin.put("/v1/settings/retention_default", {"value": {"days": 30}})
    assert put.status == 200 and put.json_body()["value"] == {"days": 30}
    assert admin.get("/v1/settings/retention_default").json_body()["version"] == 1
    assert admin.put("/v1/settings/retention_default",
                     {"value": {"days": 90}}).json_body()["version"] == 2
    assert [item["name"] for item in admin.get("/v1/settings").json_body()["items"]] == [
        "retention_default"]
    assert admin.put("/v1/settings/x", {"v": 1}).status == 400
    assert admin.delete("/v1/settings/retention_default").json_body()["deleted"] is True
    assert admin.get("/v1/settings/retention_default").status == 404


def test_settings_need_their_permissions(member):
    analyst = member("ed@example.com", "analyst")
    assert analyst.get("/v1/settings").status == 403
    assert analyst.put("/v1/settings/x", {"value": 1}).status == 403


# --------------------------------------------------------------------------- single sign-on


SSO = {"name": "idp", "issuer": "https://idp.example.com", "client_id": "trailgrep-client",
       "client_secret": "client-secret-with-at-least-32-bytes!!"}


def test_sso_connections_keep_the_client_secret_inside(app, admin):
    assert admin.post("/v1/sso-connections", {"name": "idp"}).status == 400
    made = admin.post("/v1/sso-connections", SSO)
    assert made.status == 201
    assert SSO["client_secret"] not in made.data().decode("utf-8")
    ident = made.json_body()["id"]
    listed = admin.get("/v1/sso-connections")
    assert listed.json_body()["total"] == 1
    assert SSO["client_secret"] not in listed.data().decode("utf-8")
    assert SSO["client_secret"] not in str(audit_events(app))

    status = Client(app).get("/v1/auth/status").json_body()
    assert status["sso"]["enabled"] is True and status["sso"]["provider"] == "idp"

    changed = admin.put("/v1/sso-connections/%s" % ident, dict(SSO, name="okta"))
    assert changed.status == 200 and changed.json_body()["name"] == "okta"
    assert admin.get("/v1/sso-connections/%s" % ident).json_body()["name"] == "okta"
    assert admin.delete("/v1/sso-connections/%s" % ident).json_body()["deleted"] is True
    assert Client(app).get("/v1/auth/status").json_body()["sso"]["enabled"] is False


def test_oidc_start_redirects_and_a_bad_callback_returns_to_the_login_page(app, admin):
    visitor = Client(app)
    none = visitor.get("/v1/auth/oidc/start")
    assert none.status == 400 and error_code(none) == "sso_not_configured"

    admin.post("/v1/sso-connections", dict(
        SSO, authorization_endpoint="https://login.example.com/auth",
        token_endpoint="https://idp.example.com/token",
        jwks_uri="https://idp.example.com/keys"))
    started = visitor.get("/v1/auth/oidc/start")
    assert started.status == 302
    target = header(started, "location")
    assert target.startswith("https://login.example.com/auth?")
    assert "redirect_uri=http%3A%2F%2F127.0.0.1%3A8280%2Fv1%2Fauth%2Foidc%2Fcallback" in target
    cookie = [value for value in headers_named(started, "set-cookie")
              if value.startswith("trailgrep_oidc_state=")][0]
    assert "HttpOnly" in cookie and "Path=/v1/auth/oidc" in cookie

    back = visitor.get("/v1/auth/oidc/callback?state=forged&code=x")
    assert back.status == 302
    assert header(back, "location").startswith("http://127.0.0.1:8280/#/login?error=")
    assert "trailgrep_session" not in visitor.cookies
    assert any(event["action"] == "auth.sso" and event["outcome"] == "failure"
               for event in audit_events(app))


def test_a_whole_oidc_sign_in_with_the_fake_provider(app, admin, clock):
    """Uses the fake identity provider of the auth tests; skipped when it is not there."""
    folder = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "auth")
    if folder not in sys.path:
        sys.path.append(folder)
    library = pytest.importorskip("auth_testlib")
    idp = library.FakeIdp(clock)
    app.sso_transport = idp
    made = admin.post("/v1/sso-connections", {
        "name": "okta", "issuer": library.ISSUER, "client_id": library.CLIENT_ID,
        "client_secret": library.CLIENT_SECRET, "default_roles": ["reader"],
        "group_role_map": {"secops": ["analyst"]}})
    assert made.status == 201, made.data()

    browser = Client(app)
    started = browser.get("/v1/auth/oidc/start?connection=okta")
    assert started.status == 302
    query = idp.authorize(header(started, "location"))
    back = browser.get("/v1/auth/oidc/callback?state=%s&code=good-code" % query["state"])
    assert back.status == 302 and header(back, "location") == "http://127.0.0.1:8280/"
    assert browser.cookies["trailgrep_session"].startswith("pls_")
    assert "trailgrep_oidc_state" not in browser.cookies

    me = browser.get("/v1/me").json_body()
    assert me["user"]["username"] == "alice@example.com" and me["user"]["auth"] == "sso"
    assert sorted(role["name"] for role in me["roles"]) == ["analyst", "reader"]
    again = browser.get("/v1/auth/oidc/callback?state=%s&code=good-code" % query["state"])
    assert "#/login?error=" in header(again, "location")  # a state value works once


def test_scim_tokens_are_shown_once_and_open_the_scim_mount(app, admin):
    made = admin.post("/v1/scim-tokens", {"name": "okta"})
    assert made.status == 201
    token = made.json_body()["token"]
    assert token.startswith("pscim_")
    assert made.json_body()["base_url"] == "http://127.0.0.1:8280/scim/v2"
    assert token not in admin.get("/v1/scim-tokens").data().decode("utf-8")

    idp = Client(app)
    bearer = {"Authorization": "Bearer " + token}
    listed = idp.get("/scim/v2/Users", headers=bearer)
    assert listed.status == 200 and listed.content_type == "application/scim+json"
    assert listed.json_body()["totalResults"] == 0  # only users the provider manages
    created = idp.post("/scim/v2/Users", {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "carol@example.com", "active": True}, headers=bearer)
    assert created.status == 201
    assert app.store.count("users") == 2
    assert idp.get("/scim/v2/Users", headers=bearer).json_body()["totalResults"] == 1
    assert idp.get("/scim/v2/Users", headers={"Authorization": "Bearer pscim_nope"}
                   ).status == 401
    assert idp.get("/scim/v2/Users").status == 401

    assert admin.delete("/v1/scim-tokens/%s" % made.json_body()["id"]).status == 200
    assert idp.get("/scim/v2/Users", headers=bearer).status == 401
    assert admin.post("/v1/scim-tokens", {}).status == 400


# --------------------------------------------------------------------------- sessions


def test_sessions_are_listed_and_revoked(app, admin, member):
    bob = member("bob@example.com", "reader")
    own = bob.get("/v1/sessions").json_body()
    assert own["total"] == 1 and own["items"][0]["current"] is True
    assert own["items"][0]["user"] == "bob@example.com"
    assert "token" not in str(own)

    everyone = admin.get("/v1/sessions").json_body()
    assert sorted(item["user"] for item in everyone["items"]) == ["bob@example.com", ADMIN]
    root_session = [item for item in everyone["items"] if item["current"]][0]["id"]
    refused = bob.delete("/v1/sessions/%s" % root_session)
    assert refused.status == 403
    ended = admin.delete("/v1/sessions/%s" % own["items"][0]["id"])
    assert ended.status == 200 and ended.json_body()["deleted"] is True
    assert bob.get("/v1/me").status == 401
    filtered = admin.get("/v1/sessions?user_id=%s" % bob.user_id).json_body()
    assert filtered["total"] == 0


def test_a_user_can_end_their_own_other_session(app, admin, member):
    first = member("bob@example.com", "reader")
    second = Client(app)
    second.login("bob@example.com")
    sessions = first.get("/v1/sessions").json_body()["items"]
    other = [item for item in sessions if not item["current"]][0]
    assert first.delete("/v1/sessions/%s" % other["id"]).status == 200
    assert second.get("/v1/me").status == 401 and first.get("/v1/me").status == 200
