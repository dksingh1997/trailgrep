"""What happens to someone's sessions and keys when their account changes under them:
a new password, other roles, another data scope, a disabled account, a reset second
step, and an identity provider that takes the account away.

Sessions are ended on a password change, on disable, on an MFA reset and on SCIM
deprovisioning. Roles and data scope are not copied into a session at all: they are read
again for every request, so a change shows in the very next one."""

import auth_flowlib as flow
import pytest
from auth_flowlib import PASSWORD, Client
from auth_testlib import CLIENT_ID, CLIENT_SECRET, ISSUER, REDIRECT, FakeIdp

from trailgrep.auth import Unauthenticated
from trailgrep.auth.errors import SsoError
from trailgrep.auth.scim import Scim
from trailgrep.auth.sso import SingleSignOn, claim_matches, role_mappings_problem
from trailgrep.store import ValidationError

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


def run_query(app, request):
    body = request.json_object()
    result = app.query(request, body.get("query"), body.get("start"), body.get("end"))
    return {"events": result.events}


# --- sessions when the account changes ------------------------------------------------------


def test_a_new_password_ends_every_session(app, admin, member):
    ann = member("ann@example.com", "analyst")
    phone = Client(app)
    assert phone.login("ann@example.com").status == 200
    # an administrator sets it: every session of the user ends
    assert admin.patch("/v1/users/%s" % ann.user_id,
                       {"password": "a brand new pass phrase"}).status == 200
    assert ann.get("/v1/me").status == 401 and phone.get("/v1/me").status == 401
    assert app.store.list_all("sessions", {"user_id": ann.user_id}) == []
    # the user changes it: every session but the one it was done from
    assert ann.login("ann@example.com", "a brand new pass phrase").status == 200
    assert phone.login("ann@example.com", "a brand new pass phrase").status == 200
    changed = ann.post("/v1/auth/password", {"current_password": "a brand new pass phrase",
                                             "new_password": "yet another pass phrase 9"})
    assert changed.status == 200, changed.data()
    assert ann.get("/v1/me").status == 200 and phone.get("/v1/me").status == 401


def test_roles_are_read_again_for_every_request(app, admin, member):
    ann = member("ann@example.com", "detection_engineer")
    key = Client(app, key=ann.post("/v1/api-keys", {"name": "k"}).json_body()["key"])
    for client in (ann, key):
        assert client.get("/v1/users").status == 200                  # users:read
    # the role goes: the same session and the same key lose it at once, and stay valid
    assert admin.patch("/v1/users/%s" % ann.user_id, {"roles": ["ingest"]}).status == 200
    for client in (ann, key):
        assert client.get("/v1/users").status == 403
        assert client.get("/v1/me").status == 200
    assert "users:read" not in ann.get("/v1/me").json_body()["permissions"]
    assert len(app.store.list_all("sessions", {"user_id": ann.user_id})) == 1
    # a role that is edited, or deleted from under its holders, shows the same way
    made = admin.post("/v1/roles", {"name": "lookup", "permissions": ["users:read"]})
    assert made.status == 201
    assert admin.patch("/v1/users/%s" % ann.user_id, {"roles": ["lookup"]}).status == 200
    assert ann.get("/v1/users").status == 200
    assert admin.put("/v1/roles/lookup", {"permissions": ["health:read"]}).status == 200
    assert ann.get("/v1/users").status == 403


def test_the_data_scope_is_read_again_for_every_request(app, admin, member):
    app.router.post("/v1/query", run_query, permission="query:run")
    assert admin.post("/v1/roles", {
        "name": "team", "permissions": ["query:run"],
        "data_scope": {"indexes": ["main"], "restriction_filter": "team=a"}}).status == 201
    ann = member("ann@example.com", "team")
    ask = {"query": "*", "start": "-1h"}
    assert {event["team"] for event in ann.post("/v1/query", ask).json_body()["events"]} \
        == {"a"}
    # the scope changes: the open session sees the new one in its next request
    assert admin.put("/v1/roles/team", {"permissions": ["query:run"], "data_scope": {
        "indexes": ["main"], "restriction_filter": "team=b",
        "masked_fields": ["user.email"]}}).status == 200
    events = ann.post("/v1/query", ask).json_body()["events"]
    assert {event["team"] for event in events} == {"b"}
    assert all("email" not in event["user"] for event in events)
    assert admin.put("/v1/roles/team", {"permissions": ["query:run"],
                                        "data_scope": {"indexes": []}}).status == 200
    assert ann.post("/v1/query", ask).json_body()["events"] == []


def test_disabling_a_user_ends_sessions_and_keys_at_once(app, admin, member):
    ann = member("ann@example.com", "analyst")
    key = Client(app, key=ann.post("/v1/api-keys", {"name": "k"}).json_body()["key"])
    assert admin.patch("/v1/users/%s" % ann.user_id, {"active": False}).status == 200
    assert ann.get("/v1/me").status == 401 and key.get("/v1/me").status == 401
    assert app.store.list_all("sessions", {"user_id": ann.user_id}) == []
    assert app.store.list_all("api_keys", {"user_id": ann.user_id}) == []
    assert Client(app).login("ann@example.com").status == 401
    # enabling again brings back neither
    assert admin.patch("/v1/users/%s" % ann.user_id, {"active": True}).status == 200
    assert ann.get("/v1/me").status == 401 and key.get("/v1/me").status == 401


def test_resetting_the_second_step_ends_every_session(app, admin, member):
    ann = member("ann@example.com", "analyst")
    flow.enroll(app, ann)
    assert ann.get("/v1/me").status == 200
    reset = admin.post("/v1/users/%s/mfa/reset" % ann.user_id, {"reason": "lost phone"})
    assert reset.status == 200 and reset.json_body()["reset"] is True
    assert ann.get("/v1/me").status == 401
    assert app.store.list_all("sessions", {"user_id": ann.user_id}) == []
    assert [event["detail"].get("reason") for event in flow.audit_events(app)
            if event["action"] == "mfa.reset"] == ["lost phone"]


# --- the identity provider takes the account away -------------------------------------------


@pytest.fixture
def provisioned(auth):
    """A user made through SCIM, with a session and an API key."""
    scim = Scim(auth)
    token = scim.create_token("okta")[0]

    def call(method, path, body=None):
        return scim.handle_scim(method, path, {}, body, token)

    status, made = call("POST", "/Users", {
        "schemas": [USER], "userName": "ann@example.com", "active": True})
    assert status == 201, made
    auth.set_roles(made["id"], ["analyst"])
    session, _ = auth.sessions.create(made["id"], "sso")
    key, _ = auth.keys.create(made["id"], "k")
    assert auth.authenticate(session_token=session).user_id == made["id"]
    assert auth.authenticate("Bearer " + key).user_id == made["id"]
    return call, made["id"], session, key


@pytest.mark.parametrize("how", ["put", "patch", "delete"])
def test_scim_deprovisioning_ends_sessions_and_keys_at_once(auth, store, provisioned, how):
    call, ident, session, key = provisioned
    if how == "put":
        status, _ = call("PUT", "/Users/" + ident, {
            "schemas": [USER], "userName": "ann@example.com", "active": False})
    elif how == "patch":
        status, _ = call("PATCH", "/Users/" + ident, {"schemas": [PATCH], "Operations": [
            {"op": "replace", "path": "active", "value": False}]})
    else:
        status, _ = call("DELETE", "/Users/" + ident)
    assert status in (200, 204)
    with pytest.raises(Unauthenticated):
        auth.authenticate(session_token=session)
    with pytest.raises(Unauthenticated):
        auth.authenticate("Bearer " + key)
    assert store.list_all("sessions", {"user_id": ident}) == []
    assert store.list_all("api_keys", {"user_id": ident}) == []
    if how != "delete":
        # turned on again at the provider: the old session and key stay dead
        call("PATCH", "/Users/" + ident, {"schemas": [PATCH], "Operations": [
            {"op": "replace", "path": "active", "value": True}]})
        with pytest.raises(Unauthenticated):
            auth.authenticate(session_token=session)
        with pytest.raises(Unauthenticated):
            auth.authenticate("Bearer " + key)


def test_scim_does_not_see_service_accounts(auth, provisioned):
    call, _, _, _ = provisioned
    bot = auth.service_accounts.create("ci-deploy", ["reader"])
    assert call("GET", "/Users/" + bot.id)[0] == 404
    assert call("DELETE", "/Users/" + bot.id)[0] == 404
    listed = call("GET", "/Users")[1]["Resources"]
    assert [item["userName"] for item in listed] == ["ann@example.com"]
    assert auth.service_accounts.get(bot.id).body["active"] is True


# --- single sign-on: claims to roles --------------------------------------------------------


def connection(store, **changes):
    body = {"name": "okta", "issuer": ISSUER, "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET, "default_roles": ["reader"],
            "role_mappings": [
                {"claim": "department", "value": "security", "roles": ["analyst"]},
                {"claim": "groups", "value": "detection", "roles": ["detection_engineer"]},
                {"claim": "level", "value": 3, "roles": ["ingest"]},
                {"claim": "is_lead", "value": "true", "roles": ["agent"]},
                {"claim": "department", "value": "ghosts", "roles": ["no-such-role"]}]}
    body.update(changes)
    return store.create("sso_connections", body)


def sign_in(sso, idp, **claims):
    idp.claims = claims
    url, state = sso.begin_login("okta", REDIRECT)
    idp.authorize(url)
    return sso.finish_login({"state": state, "code": "good-code"})


def test_claims_map_to_roles_at_every_sign_in(auth, store, clock):
    connection(store)
    idp = FakeIdp(clock)
    sso = SingleSignOn(auth, idp)
    first = sign_in(sso, idp, department="security", groups=["detection", "other"],
                    level=3, is_lead=True)
    assert first.roles == ["reader", "analyst", "detection_engineer", "ingest", "agent"]
    user = store.get("users", first.user_id)
    assert user.body["sso_roles"] == first.roles and user.body["roles"] == []
    assert "rules:promote" in auth.access.permissions(first.principal)
    # the group and the claims are gone at the provider: so are the roles, at the next
    # sign-in. A role an administrator gave directly is not touched.
    auth.set_roles(first.user_id, ["ingest"])
    second = sign_in(sso, idp, department="finance", groups=["other"], level=2,
                     is_lead=False)
    assert second.user_id == first.user_id and second.roles == ["reader"]
    user = store.get("users", first.user_id)
    assert user.body["sso_roles"] == ["reader"] and user.body["roles"] == ["ingest"]
    assert "rules:promote" not in auth.access.permissions(second.principal)
    # the session from before the change reads the new roles too
    assert "rules:promote" not in auth.access.permissions(first.principal)
    third = sign_in(sso, idp, department="ghosts", groups=None)
    assert third.roles == ["reader"]                 # a name that is no role gives nothing


@pytest.mark.parametrize("found,wanted,same", [
    ("security", "security", True), ("Security", "security", False),
    (["a", "security"], "security", True), (["a"], "security", False),
    (3, 3, True), (3, "3", True), ("3", 3, True), (True, "true", True),
    (False, "true", False), (None, "security", False), ({"x": 1}, "x", False),
    ([["security"]], "security", False),
])
def test_how_a_claim_matches(found, wanted, same):
    assert claim_matches(found, wanted) is same


@pytest.mark.parametrize("mappings", [
    "analyst", [["department", "security"]], [{"claim": "", "value": "x", "roles": ["a"]}],
    [{"claim": "d", "value": "", "roles": ["a"]}], [{"claim": "d", "value": True, "roles": ["a"]}],
    [{"claim": "d", "value": "x", "roles": []}], [{"claim": "d", "value": "x", "roles": "a"}],
    [{"claim": "d", "value": "x", "role": ["a"], "roles": ["a"]}],
    [{"claim": "d", "value": "x", "roles": ["a"]}] * 201,
])
def test_faulty_role_mappings_are_refused_when_saved(store, mappings):
    assert role_mappings_problem(mappings)
    with pytest.raises(ValidationError) as caught:
        connection(store, role_mappings=mappings)
    assert caught.value.field == "role_mappings"
    with pytest.raises(ValidationError):
        connection(store, role_mappings=None, require_verified_email="yes")


def test_a_verified_email_can_be_required(auth, store, clock):
    connection(store, require_verified_email=True)
    idp = FakeIdp(clock)
    sso = SingleSignOn(auth, idp)
    for claim in (None, False, "true"):
        with pytest.raises(SsoError) as caught:
            sign_in(sso, idp, email_verified=claim)
        assert caught.value.reason == "email_not_verified" and caught.value.status == 403
    assert store.count("users") == 0
    assert sign_in(sso, idp, email_verified=True).created is True
    # without the option a missing claim is let through, and only "not verified" is refused
    store.delete("sso_connections", store.list_all("sso_connections")[0].id)
    connection(store, name="okta")
    assert sign_in(sso, idp, email_verified=None, sub="idp-user-2",
                   email="bob@example.com").created is True
    with pytest.raises(SsoError):
        sign_in(sso, idp, email_verified=False, sub="idp-user-3", email="eve@example.com")


def test_single_sign_on_does_not_adopt_a_service_account(auth, store, clock):
    connection(store, link_local_users=True, username_claim="preferred_username")
    bot = auth.service_accounts.create("ci-deploy", ["admin"])
    idp = FakeIdp(clock)
    with pytest.raises(SsoError) as caught:
        sign_in(SingleSignOn(auth, idp), idp, preferred_username="ci-deploy")
    assert caught.value.reason == "account_conflict"
    assert "sso" not in store.get("users", bot.id).body
    assert store.list_all("sessions") == []
