"""Nobody hands out more than they hold: roles, role assignments, keys, service accounts,
and the take-over paths (another account's password or second step).

`manager` below may manage users, roles and keys and may search, and nothing else. Without
the ceiling that would be every permission in three requests."""

import auth_flowlib as flow
import pytest
from auth_flowlib import PASSWORD, Client

from trailgrep.auth.errors import GrantExceedsOwn
from trailgrep.auth.rbac import Principal

CODE = "grant_exceeds_own_rights"
MANAGE = ["users:read", "users:manage", "keys:read", "keys:manage", "query:run",
          "indexes:read"]


def role(admin, name, permissions, **scope):
    body = {"name": name, "permissions": permissions,
            "data_scope": dict({"indexes": ["*"]}, **scope)}
    made = admin.post("/v1/roles", body)
    assert made.status == 201, made.data()
    return name


@pytest.fixture
def manager(admin, member):
    role(admin, "manager", MANAGE)
    role(admin, "searcher", ["query:run", "indexes:read"])
    return member("mia@example.com", "manager")


@pytest.fixture
def narrow(admin, member):
    """A manager who reads only team a's events in `main`, without email addresses."""
    role(admin, "manager-main", MANAGE, indexes=["main"], restriction_filter="team=a",
         masked_fields=["user.email"])
    role(admin, "searcher", ["query:run", "indexes:read"])
    return member("nat@example.com", "manager-main")


def refused(response):
    assert response.status == 403, response.data()
    assert flow.error_code(response) == CODE, response.data()
    return flow.error_message(response)


# --- roles ----------------------------------------------------------------------------------


def test_a_role_cannot_give_what_its_author_lacks(app, manager):
    message = refused(manager.post("/v1/roles", {"name": "all", "permissions": ["*"],
                                                 "indexes": ["*"]}))
    assert "permissions you do not hold" in message and "hold yourself" in message
    refused(manager.post("/v1/roles", {"name": "rules", "permissions": ["rules:write"]}))
    denied = [event for event in flow.audit_events(app)
              if event["action"] == "access.denied" and "why" in event["detail"]]
    assert len(denied) == 2 and denied[-1]["outcome"] == "denied"
    assert denied[-1]["detail"]["reason"] == "grant exceeds the caller's own rights"
    assert denied[-1]["detail"]["permissions"] == ["rules:write"]
    assert denied[-1]["actor"]["name"] == "mia@example.com"
    assert manager.get("/v1/roles/all").status == 404 and \
        manager.get("/v1/roles/rules").status == 404
    # what they hold, they may hand on
    assert manager.post("/v1/roles", {"name": "lookers", "permissions": ["query:run"],
                                      "indexes": ["main"]}).status == 201


def test_a_role_cannot_be_edited_into_more(manager, admin):
    # the classic: add * to the role you hold yourself
    refused(manager.put("/v1/roles/manager", {"permissions": MANAGE + ["settings:write"],
                                              "indexes": ["*"]}))
    refused(manager.put("/v1/roles/searcher", {"permissions": ["*"], "indexes": ["*"]}))
    assert "settings:write" not in manager.get("/v1/me").json_body()["permissions"]
    # the description of a stronger role can still be corrected: nothing is granted
    role(admin, "strong", ["rules:write", "query:run"])
    same = manager.put("/v1/roles/strong", {"permissions": ["rules:write", "query:run"],
                                            "indexes": ["*"], "description": "Rule authors"})
    assert same.status == 200, same.data()
    # taking a permission away from it is a change of what it grants, so it is checked
    # as a whole and refused: someone who holds it has to do that
    refused(manager.put("/v1/roles/strong", {"permissions": ["rules:write"],
                                             "indexes": ["*"]}))
    assert manager.put("/v1/roles/searcher", {"permissions": ["query:run"],
                                              "indexes": ["main"]}).status == 200


# --- giving roles to accounts ---------------------------------------------------------------


def test_roles_cannot_be_given_beyond_the_givers_own(manager, admin, member):
    ann = member("ann@example.com", "analyst")
    refused(manager.patch("/v1/users/%s" % manager.user_id, {"roles": ["manager", "admin"]}))
    refused(manager.patch("/v1/users/%s" % ann.user_id, {"roles": ["analyst", "admin"]}))
    # `reader` looks small, and still reads alerts and cases, which the manager cannot
    refused(manager.patch("/v1/users/%s" % ann.user_id, {"roles": ["analyst", "reader"]}))
    refused(manager.post("/v1/users", {"username": "new@example.com", "password": PASSWORD,
                                       "roles": ["admin"]}))
    assert admin.get("/v1/users").json_body()["total"] == 3
    # within their own rights it works, and roles can always be taken away or kept
    assert manager.patch("/v1/users/%s" % ann.user_id,
                         {"roles": ["analyst", "searcher"]}).status == 200
    assert manager.patch("/v1/users/%s" % ann.user_id, {"roles": ["analyst"]}).status == 200
    assert manager.patch("/v1/users/%s" % ann.user_id, {"roles": []}).status == 200
    assert manager.post("/v1/users", {"username": "new@example.com", "password": PASSWORD,
                                      "roles": ["searcher"]}).status == 201


def test_another_accounts_password_and_second_step_are_not_a_way_up(app, manager, admin, member):
    message = refused(manager.patch("/v1/users/%s" % admin.user_id,
                                    {"password": "an entirely new pass phrase"}))
    assert flow.ADMIN in message
    assert Client(app).login(flow.ADMIN).status == 200                  # unchanged
    refused(manager.post("/v1/users/%s/mfa/reset" % admin.user_id, {}))
    # an account that holds no more than the manager: allowed
    sam = member("sam@example.com", "searcher")
    assert manager.patch("/v1/users/%s" % sam.user_id,
                         {"password": "an entirely new pass phrase"}).status == 200
    assert manager.post("/v1/users/%s/mfa/reset" % sam.user_id, {}).status == 200
    # and their own, as before
    assert manager.patch("/v1/users/%s" % manager.user_id,
                         {"password": "another new pass phrase 77"}).status == 200


# --- keys -----------------------------------------------------------------------------------


def test_a_key_in_a_stronger_accounts_name_is_refused(app, manager, admin, member):
    refused(manager.post("/v1/api-keys", {"name": "theirs", "user_id": admin.user_id}))
    assert admin.get("/v1/api-keys").json_body()["total"] == 0
    # for an account within the manager's rights, and for themselves, it works
    sam = member("sam@example.com", "searcher")
    assert manager.post("/v1/api-keys", {"name": "sam's",
                                         "user_id": sam.user_id}).status == 201
    assert manager.post("/v1/api-keys", {"name": "mine"}).status == 201


def test_a_narrow_key_cannot_mint_a_wider_one(app, admin):
    role(admin, "keymaker", ["keys:manage", "keys:read", "users:manage", "users:read"])
    assert admin.patch("/v1/users/%s" % admin.user_id,
                       {"roles": ["admin", "keymaker"]}).status == 200
    small = admin.post("/v1/api-keys", {"name": "small", "roles": ["keymaker"]}).json_body()
    key = Client(app, key=small["key"])
    assert "settings:write" not in key.get("/v1/me").json_body()["permissions"]
    # same owner, more roles than the key that asks: refused
    refused(key.post("/v1/api-keys", {"name": "big", "roles": ["admin"]}))
    refused(key.post("/v1/api-keys", {"name": "big"}))                  # all the owner's
    # nor may it set its owner's password and sign in as them
    refused(key.patch("/v1/users/%s" % admin.user_id, {"password": "a new pass phrase 123"}))
    assert key.post("/v1/api-keys", {"name": "same", "roles": ["keymaker"]}).status == 201


# --- service accounts -----------------------------------------------------------------------


def test_a_service_account_gets_no_more_than_its_creator_holds(app, manager, admin):
    refused(manager.post("/v1/service-accounts", {"name": "bot", "roles": ["admin"]}))
    refused(manager.post("/v1/service-accounts", {"name": "bot", "roles": ["analyst"]}))
    assert admin.get("/v1/service-accounts").json_body()["total"] == 0
    made = manager.post("/v1/service-accounts", {"name": "bot", "roles": ["searcher"]})
    assert made.status == 201, made.data()
    path = "/v1/service-accounts/%s" % made.json_body()["id"]
    refused(manager.put(path, {"roles": ["searcher", "admin"]}))
    assert manager.put(path, {"roles": ["searcher"], "description": "x"}).status == 200
    assert manager.post(path + "/keys", {"name": "k"}).status == 201
    # an administrator's service account: no key for the manager
    strong = admin.post("/v1/service-accounts", {"name": "deploy", "roles": ["admin"]})
    strong_path = "/v1/service-accounts/%s" % strong.json_body()["id"]
    refused(manager.post(strong_path + "/keys", {"name": "k"}))
    refused(manager.post("/v1/api-keys", {"name": "k",
                                          "user_id": strong.json_body()["id"]}))
    # roles it already holds may stay while something else changes
    assert manager.put(strong_path, {"roles": ["admin"], "description": "y"}).status == 200
    assert admin.get(strong_path + "/keys").json_body()["total"] == 0


# --- data scope -----------------------------------------------------------------------------


def test_data_cannot_be_given_beyond_the_givers_own_scope(narrow, admin):
    def make(name, **scope):
        return narrow.post("/v1/roles", {"name": name, "permissions": ["query:run"],
                                         "data_scope": scope})
    assert "outside your own data scope" in refused(make("r1", indexes=["*"]))
    assert "outside your own data scope" in refused(make("r2", indexes=["other"]))
    assert "restriction filter" in refused(make(
        "r3", indexes=["main"], masked_fields=["user.email"]))
    assert "restriction filter" in refused(make(
        "r4", indexes=["main"], restriction_filter="team=b", masked_fields=["user.email"]))
    assert "masked" in refused(make("r5", indexes=["main"], restriction_filter="team=a"))
    ok = make("r6", indexes=["main"], restriction_filter="team=a",
              masked_fields=["user.email", "user.name"])
    assert ok.status == 201, ok.data()
    assert make("r7", indexes=[]).status == 201                          # no data at all
    # `searcher` reads every index: not theirs to give
    refused(narrow.post("/v1/users", {"username": "x@example.com", "roles": ["searcher"]}))
    assert narrow.post("/v1/users", {"username": "x@example.com",
                                     "roles": ["r6"]}).status == 201


def test_a_service_account_scope_can_bring_a_wide_role_inside(narrow):
    own = {"indexes": ["main"], "restriction_filter": "team=a",
           "masked_fields": ["user.email"]}
    refused(narrow.post("/v1/service-accounts", {"name": "bot", "roles": ["searcher"]}))
    refused(narrow.post("/v1/service-accounts", {
        "name": "bot", "roles": ["searcher"], "scope": {"indexes": ["main"]}}))
    made = narrow.post("/v1/service-accounts", {"name": "bot", "roles": ["searcher"],
                                                "scope": own})
    assert made.status == 201, made.data()
    path = "/v1/service-accounts/%s" % made.json_body()["id"]
    assert narrow.post(path + "/keys", {"name": "k"}).status == 201
    # dropping or widening the scope later is a grant like any other
    refused(narrow.put(path, {"roles": ["searcher"]}))
    refused(narrow.put(path, {"roles": ["searcher"], "scope": dict(own, indexes=["*"])}))
    tighter = dict(own, masked_fields=["user.email", "src_ip"])
    assert narrow.put(path, {"roles": ["searcher"], "scope": tighter}).status == 200


def test_either_of_two_filters_the_giver_reads_through_will_do(auth):
    for team in ("a", "b"):
        auth.store.create("roles", {"name": "team-" + team, "permissions": ["query:run"],
                                    "indexes": ["main"],
                                    "restriction_filter": "team=" + team})
    user = auth.create_user("both@example.com", PASSWORD, roles=["team-a", "team-b"])
    actor = Principal("user", user_id=user.id, username="both@example.com")
    grant = {"name": "g", "permissions": ["query:run"], "indexes": ["main"]}
    assert auth.ceiling.problem(actor, [dict(grant, restriction_filter="team=a")]) is None
    assert auth.ceiling.problem(actor, [dict(grant, restriction_filter="team=b")]) is None
    assert auth.ceiling.problem(actor, [dict(grant, restriction_filter="team=c")])
    assert auth.ceiling.problem(actor, [grant])["role"] == "g"


# --- who is not bound -----------------------------------------------------------------------


def test_the_server_the_bootstrap_and_provisioning_are_not_bound(auth):
    # these are how rights enter the system in the first place
    assert auth.create_user("root@example.com", PASSWORD, roles=["admin"]).id
    scim = {"id": "scim_01", "type": "scim", "name": "okta"}
    made = auth.create_user("from-idp@example.com", roles=["admin"], actor=scim)
    auth.set_roles(made.id, ["admin", "analyst"], actor=scim)
    auth.set_roles(made.id, ["admin"], actor=Principal.system())
    record = auth.bootstrap({"TRAILGREP_ADMIN_API_KEY": "tgk_" + "ab" * 16})
    assert record is not None and record.body["roles"] == ["admin"]
    # a person is bound, also when the call does not come through a route
    weak = auth.create_user("weak@example.com", PASSWORD, roles=["reader"])
    actor = Principal("user", user_id=weak.id, username="weak@example.com")
    with pytest.raises(GrantExceedsOwn) as caught:
        auth.set_roles(made.id, ["admin", "analyst"], actor=actor)
    assert caught.value.status == 403 and caught.value.code == CODE
    with pytest.raises(GrantExceedsOwn):
        auth.keys.create(made.id, "k", actor=actor)
    with pytest.raises(GrantExceedsOwn):
        auth.set_password(made.id, "a brand new pass phrase", actor=actor)


def test_an_administrator_is_never_stopped(admin, member):
    role(admin, "everything", ["*"])
    ann = member("ann@example.com", "analyst")
    assert admin.patch("/v1/users/%s" % ann.user_id,
                       {"roles": ["everything", "admin"]}).status == 200
    assert admin.post("/v1/api-keys", {"name": "k", "user_id": ann.user_id}).status == 201
    assert admin.patch("/v1/users/%s" % ann.user_id,
                       {"password": "a brand new pass phrase"}).status == 200
    assert admin.post("/v1/service-accounts", {"name": "bot",
                                               "roles": ["admin"]}).status == 201
