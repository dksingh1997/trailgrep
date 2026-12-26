"""Service accounts as their own thing: the routes, the keys made for them, the narrower
data scope, and every way one could be made to sign in."""

import auth_flowlib as flow
import pytest
from auth_flowlib import PASSWORD, Client

from trailgrep.auth import AuthError
from trailgrep.auth.rbac import Principal
from trailgrep.store import ValidationError

BOOT_KEY = "tgk_0123456789abcdef0123456789abcdef"
VIEW_KEYS = {"id", "name", "description", "roles", "scope", "enabled", "created_by",
             "created_by_id", "created_at", "updated_at", "version", "last_used_at",
             "last_used_from", "key_count", "permissions", "data_scope"}


def account(admin, name="ci-deploy", roles=("reader",), **more):
    made = admin.post("/v1/service-accounts", dict({"name": name, "roles": list(roles)},
                                                   **more))
    assert made.status == 201, made.data()
    return made.json_body()


def key_for(app, admin, ident, **body):
    made = admin.post("/v1/service-accounts/%s/keys" % ident, dict({"name": "pipeline"},
                                                                   **body))
    assert made.status == 201, made.data()
    return made.json_body(), Client(app, key=made.json_body()["key"])


def run_query(app, request):
    body = request.json_object()
    result = app.query(request, body.get("query"), body.get("start"), body.get("end"))
    return {"events": result.events}


# --- the object -----------------------------------------------------------------------------


def test_create_read_list_change_and_delete(app, admin):
    made = account(admin, description="Ships rules from the pipeline",
                   roles=["detection_engineer"])
    assert set(made) == VIEW_KEYS
    assert made["name"] == "ci-deploy" and made["enabled"] is True
    assert made["description"] == "Ships rules from the pipeline"
    assert made["roles"] == ["detection_engineer"] and made["scope"] is None
    assert made["created_by"] == flow.ADMIN and made["created_by_id"] == admin.user_id
    assert made["last_used_at"] is None and made["key_count"] == 0
    assert "rules:write" in made["permissions"] and "users:manage" not in made["permissions"]
    assert made["data_scope"]["indexes"][0] == "*"

    ident = made["id"]
    assert admin.get("/v1/service-accounts/%s" % ident).json_body() == made
    listed = admin.get("/v1/service-accounts").json_body()
    assert listed["total"] == 1 and listed["items"] == [made]

    changed = admin.put("/v1/service-accounts/%s" % ident, {
        "roles": ["reader"], "description": "Reads only", "version": made["version"]})
    assert changed.status == 200, changed.data()
    body = changed.json_body()
    assert body["roles"] == ["reader"] and body["description"] == "Reads only"
    assert body["version"] == made["version"] + 1 and body["enabled"] is True
    # description and scope that are left out are cleared; enabled is kept
    assert admin.put("/v1/service-accounts/%s" % ident,
                     {"roles": ["reader"]}).json_body()["description"] == ""

    gone = admin.delete("/v1/service-accounts/%s" % ident)
    assert gone.status == 200 and gone.json_body() == {"deleted": True, "id": ident}
    assert admin.get("/v1/service-accounts/%s" % ident).status == 404
    # the store wrote the events; a service account is a user of type service
    assert [name for name in flow.actions(app) if name.startswith("user.")][-4:] == [
        "user.create", "user.update", "user.update", "user.delete"]


@pytest.mark.parametrize("body,field", [
    ({"roles": ["reader"]}, "name"),
    ({"name": "has space", "roles": []}, "name"),
    ({"name": "ann@example.com", "roles": []}, "name"),
    ({"name": "ok", "roles": "reader"}, "roles"),
    ({"name": "ok", "roles": ["no-such-role"]}, "roles"),
    ({"name": "ok", "roles": [], "enabled": "yes"}, "enabled"),
    ({"name": "ok", "roles": [], "description": "x" * 501}, "description"),
    ({"name": "ok", "roles": [], "scope": {"index": ["main"]}}, "scope.index"),
    ({"name": "ok", "roles": [], "scope": {"indexes": ["_audit"]}}, "scope.indexes"),
    ({"name": "ok", "roles": [], "scope": {"restriction_filter": "a=("}},
     "scope.restriction_filter"),
    ({"name": "ok", "roles": [], "password": PASSWORD}, "password"),
    ({"name": "ok", "role": ["reader"]}, "role"),
])
def test_a_faulty_body_is_refused_and_nothing_is_saved(admin, body, field):
    refused = admin.post("/v1/service-accounts", body)
    assert refused.status == 400, refused.data()
    assert refused.json_body()["error"].get("field") == field
    assert admin.get("/v1/service-accounts").json_body()["total"] == 0


def test_change_needs_the_full_role_list_and_cannot_rename(admin):
    made = account(admin)
    path = "/v1/service-accounts/%s" % made["id"]
    assert flow.error_code(admin.put(path, {"description": "x"})) == "invalid_resource"
    renamed = admin.put(path, {"name": "other", "roles": ["reader"]})
    assert renamed.status == 400 and "renamed" in flow.error_message(renamed)
    stale = admin.put(path, {"roles": ["reader"], "version": 99})
    assert stale.status == 409 and flow.error_code(stale) == "version_conflict"
    assert admin.put(path, {"name": "ci-deploy", "roles": ["analyst"]}).status == 200


def test_the_name_is_taken_once_and_people_are_not_service_accounts(admin, member):
    account(admin)
    again = admin.post("/v1/service-accounts", {"name": "ci-deploy", "roles": []})
    assert again.status == 409
    ann = member("ann@example.com", "analyst")
    for method in ("get", "delete"):
        assert getattr(admin, method)("/v1/service-accounts/%s" % ann.user_id).status == 404
    assert admin.put("/v1/service-accounts/%s" % ann.user_id, {"roles": []}).status == 404
    assert admin.post("/v1/service-accounts/%s/keys" % ann.user_id,
                      {"name": "x"}).status == 404
    assert admin.get("/v1/users/%s" % ann.user_id).status == 200      # still a user


def test_the_bootstrap_account_and_older_service_users_show_up(tmp_path, clock):
    env = {"TRAILGREP_SECRET_KEY": flow.SECRET_KEY if hasattr(flow, "SECRET_KEY")
           else "test-only-secret-key-0123456789abcdef", "TRAILGREP_ADMIN_API_KEY": BOOT_KEY}
    app = flow.make_app(tmp_path, clock=clock, env=env)
    try:
        # a user of type service made the old way, before there were routes for them
        app.auth.create_user("legacy-bot", roles=["ingest"], type="service")
        boot = Client(app, key=BOOT_KEY)
        listed = boot.get("/v1/service-accounts").json_body()["items"]
        assert [(item["name"], item["roles"]) for item in listed] == [
            ("admin", ["admin"]), ("legacy-bot", ["ingest"])]
        first = listed[0]
        assert first["created_by"] == "system" and first["key_count"] == 1
        assert first["last_used_at"] is not None and first["last_used_from"] == "198.51.100.7"
        keys = boot.get("/v1/service-accounts/%s/keys" % first["id"]).json_body()["items"]
        assert [key["name"] for key in keys] == ["bootstrap (TRAILGREP_ADMIN_API_KEY)"]
        assert keys[0]["service_account"] is True and "key" not in keys[0]
        # the key cannot remove the ground it stands on
        assert flow.error_code(boot.delete("/v1/service-accounts/%s" % first["id"])) \
            == "self_change"
        assert flow.error_code(boot.put("/v1/service-accounts/%s" % first["id"], {
            "roles": ["admin"], "enabled": False})) == "self_change"
        # and a service account never ends first-run setup
        assert app.first_run is True
    finally:
        app.close()


def test_reading_needs_users_read_and_writing_users_manage(app, admin, member):
    made = account(admin)
    ann = member("ann@example.com", "analyst")                  # no users:read
    assert ann.get("/v1/service-accounts").status == 403
    assert ann.post("/v1/service-accounts", {"name": "x", "roles": []}).status == 403
    eve = member("eve@example.com", "detection_engineer")       # users:read, not manage
    assert eve.get("/v1/service-accounts").json_body()["total"] == 1
    assert eve.post("/v1/service-accounts", {"name": "x", "roles": []}).status == 403
    assert eve.put("/v1/service-accounts/%s" % made["id"], {"roles": []}).status == 403
    assert eve.delete("/v1/service-accounts/%s" % made["id"]).status == 403
    assert eve.post("/v1/service-accounts/%s/keys" % made["id"], {"name": "x"}).status == 403
    assert Client(app).get("/v1/service-accounts").status == 401


# --- keys -----------------------------------------------------------------------------------


def test_keys_are_made_listed_and_revoked_for_the_account(app, admin, member):
    made = account(admin, roles=["reader", "ingest"])
    shown, client = key_for(app, admin, made["id"], roles=["reader"], expires_in_days=30)
    assert shown["key"].startswith("tgk_") and shown["user_id"] == made["id"]
    assert shown["owner"] == "ci-deploy" and shown["roles"] == ["reader"]
    assert shown["service_account"] is True and shown["expires_at"]
    # who made it stays on the key: the playbook rule and the audit log lead back there
    assert shown["created_by_id"] == admin.user_id and shown["created_by_other"] is True
    me = client.get("/v1/me").json_body()
    assert me["user"]["type"] == "service" and me["auth"]["kind"] == "api_key"
    assert [role["name"] for role in me["roles"]] == ["reader"]

    path = "/v1/service-accounts/%s/keys" % made["id"]
    listed = admin.get(path).json_body()["items"]
    assert [item["id"] for item in listed] == [shown["id"]] and "key" not in listed[0]
    seen = admin.get("/v1/service-accounts/%s" % made["id"]).json_body()
    assert seen["key_count"] == 1 and seen["last_used_at"] and seen["last_used_from"]

    # a role the account does not hold cannot ride on its key
    assert admin.post(path, {"name": "x", "roles": ["admin"]}).status == 400
    # a key of someone else is not reachable through this account
    ann = member("ann@example.com", "analyst")
    own = ann.post("/v1/api-keys", {"name": "mine"}).json_body()
    assert admin.delete("%s/%s" % (path, own["id"])).status == 404
    assert Client(app, key=own["key"]).get("/v1/me").status == 200

    assert admin.delete("%s/%s" % (path, shown["id"])).status == 200
    assert client.get("/v1/me").status == 401
    assert admin.delete("%s/%s" % (path, shown["id"])).status == 404


def test_turning_an_account_off_stops_its_keys_and_on_brings_them_back(app, admin):
    made = account(admin)
    _, client = key_for(app, admin, made["id"])
    path = "/v1/service-accounts/%s" % made["id"]
    assert client.get("/v1/me").status == 200
    off = admin.put(path, {"roles": ["reader"], "enabled": False})
    assert off.status == 200 and off.json_body()["enabled"] is False
    assert client.get("/v1/me").status == 401
    assert admin.put(path, {"roles": ["reader"]}).json_body()["enabled"] is False  # kept
    assert admin.put(path, {"roles": ["reader"], "enabled": True}).status == 200
    assert client.get("/v1/me").status == 200
    # deleting it takes the keys with it
    assert admin.delete(path).status == 200
    assert client.get("/v1/me").status == 401
    assert admin.get("/v1/api-keys").json_body()["total"] == 0


# --- the narrower data scope ----------------------------------------------------------------


def test_the_scope_only_takes_away(app, admin):
    app.router.post("/v1/query", run_query, permission="query:run")
    whole = account(admin, name="wide", roles=["reader"])
    narrow = account(admin, name="narrow", roles=["reader"], scope={
        "indexes": ["main"], "restriction_filter": "team=a", "masked_fields": ["user.email"]})
    assert narrow["scope"] == {"indexes": ["main"], "restriction_filter": "team=a",
                               "masked_fields": ["user.email"]}
    assert narrow["data_scope"]["indexes"][0] == "main"
    assert narrow["data_scope"]["restriction_filters"] == ["team=a"]
    assert narrow["permissions"] == whole["permissions"]

    _, wide_key = key_for(app, admin, whole["id"])
    _, narrow_key = key_for(app, admin, narrow["id"])
    everything = wide_key.post("/v1/query", {"query": "*", "start": "-1h"}).json_body()
    assert len(everything["events"]) == 8                       # six in main, two in other
    some = narrow_key.post("/v1/query", {"query": "*", "start": "-1h"})
    assert some.status == 200, some.data()
    events = some.json_body()["events"]
    assert len(events) == 3 and {event["team"] for event in events} == {"a"}
    assert all("email" not in (event.get("user") or {}) for event in events)
    assert all("name" in event["user"] for event in events)

    # a role with its own filter keeps it: both must hold
    role = admin.post("/v1/roles", {"name": "team-b", "permissions": ["query:run"],
                                    "data_scope": {"indexes": ["*"],
                                                   "restriction_filter": "team=b"}})
    assert role.status == 201, role.data()
    both = account(admin, name="both", roles=["team-b"],
                   scope={"restriction_filter": "msg=hello*"})
    _, both_key = key_for(app, admin, both["id"])
    found = both_key.post("/v1/query", {"query": "*", "start": "-1h"}).json_body()["events"]
    assert {event["team"] for event in found} == {"b"}
    assert all(event["msg"].startswith("hello") for event in found) and len(found) == 3

    # an index pattern the roles do not cover gives nothing
    none = account(admin, name="none", roles=["ingest"], scope={"indexes": ["main"]})
    assert none["data_scope"]["indexes"] == []


# --- a service account never signs in -------------------------------------------------------


def test_no_password_no_session_no_single_sign_on(app, admin):
    made = account(admin, roles=["admin"])
    ident = made["id"]
    auth = app.auth
    # no password at creation, through either route
    assert admin.post("/v1/users", {"username": "bot2", "type": "service",
                                    "password": PASSWORD, "roles": []}).status == 400
    with pytest.raises(ValidationError):
        auth.create_user("bot3", PASSWORD, type="service")
    # none later
    later = admin.patch("/v1/users/%s" % ident, {"password": PASSWORD})
    assert later.status == 403 and flow.error_code(later) == "service_account"
    with pytest.raises(AuthError):
        auth.set_password(ident, PASSWORD)
    # a hash that got into the store some other way is not honoured
    from trailgrep.auth.passwords import hash_password
    auth.store.mutate("users", ident, lambda body: body.update(
        {"password_hash": hash_password(PASSWORD, 1000)}), internal=True)
    refused = Client(app).login("ci-deploy", PASSWORD)
    assert refused.status == 401
    assert flow.audit_events(app)[-1]["detail"]["reason"] == "service account"
    # no session, however the sign-in got that far
    with pytest.raises(AuthError) as caught:
        auth.sessions.create(ident)
    assert caught.value.code == "service_account"
    # and one that already exists stops working
    token, session = auth.sessions.create(admin.user_id)
    auth.store.mutate("sessions", session.id, lambda body: body.update({"user_id": ident}),
                      internal=True)
    with pytest.raises(AuthError):
        auth.authenticate(session_token=token)
    assert auth.store.find("sessions", session.id) is None
    # no second step to set up: that needs a session
    with pytest.raises(AuthError):
        auth.enroll_begin(Principal("api_key", user_id=ident, key_id="key_x"), PASSWORD)
    assert auth.mfa.status(ident)["enabled"] is False
    # with the only person gone, the service account alone does not count as someone
    # who can sign in: setup opens again
    assert app.first_run is False
    auth.store.mutate("users", admin.user_id, lambda body: body.pop("password_hash") and None,
                      internal=True)
    assert app.first_run is True


# --- the playbook rule: nobody approves their own run ---------------------------------------


def people(auth):
    made = {}
    for name in ("hana@example.com", "gus@example.com"):
        made[name] = auth.create_user(name, "correct horse battery staple", roles=["admin"])
    sessions = {name: auth.login(name, "correct horse battery staple")[1] for name in made}
    return made["hana@example.com"], sessions["hana@example.com"], sessions["gus@example.com"]


def asked_by(store, principal):
    from trailgrep.respond.runs import people_behind
    return {"kind": principal.kind, "id": principal.id, "user_id": principal.user_id,
            "key_id": principal.key_id,
            "behind": people_behind(store, principal.kind, principal.key_id,
                                    principal.user_id)}


def test_a_key_of_a_service_account_leads_back_to_whoever_made_it(auth, store):
    from trailgrep.respond.runs import people_behind, same_person
    hana, hana_session, gus_session = people(auth)
    bot = auth.service_accounts.create("bot", ["admin"], actor=hana_session)
    key, record = auth.service_accounts.create_key(bot.id, "by hana", actor=hana_session)
    principal = auth.authenticate("Bearer " + key)
    assert principal.key_created_by == hana.id
    assert people_behind(store, principal.kind, principal.key_id, principal.user_id) \
        == [bot.id, hana.id]
    request = asked_by(store, principal)
    # the service account asked for the run: its maker may not approve it, someone else may
    assert same_person(request, hana_session, store) is True
    assert same_person(request, gus_session, store) is False
    # nor may the account approve its own run through another of its keys
    other, _ = auth.service_accounts.create_key(bot.id, "by gus", actor=gus_session)
    assert same_person(request, auth.authenticate("Bearer " + other), store) is True
    # and the other way round: hana asked, her service account's key may not approve
    assert same_person(asked_by(store, hana_session), principal, store) is True


def test_the_maker_stays_on_the_key_when_the_key_that_made_it_is_gone(auth, store):
    hana, hana_session, _ = people(auth)
    bot = auth.service_accounts.create("bot", ["admin"], actor=hana_session)
    personal, parent = auth.keys.create(hana.id, "hana's own", actor=hana_session)
    key, record = auth.service_accounts.create_key(
        bot.id, "made with a key", actor=auth.authenticate("Bearer " + personal))
    assert record.body["created_by_user_id"] == hana.id
    auth.keys.revoke(parent.id)
    assert auth.keys.creator_of(store.get("api_keys", record.id)) == hana.id
    assert auth.authenticate("Bearer " + key).key_created_by == hana.id
    assert auth.keys.attribution(store.get("api_keys", record.id))["created_by_id"] == hana.id


def test_the_playbook_rule_holds_when_the_key_that_made_the_key_is_gone(auth, store):
    from trailgrep.respond.runs import same_person
    hana, hana_session, _ = people(auth)
    bot = auth.service_accounts.create("bot", ["admin"], actor=hana_session)
    personal, parent = auth.keys.create(hana.id, "hana's own", actor=hana_session)
    key, _ = auth.service_accounts.create_key(
        bot.id, "made with a key", actor=auth.authenticate("Bearer " + personal))
    auth.keys.revoke(parent.id)
    request = asked_by(store, auth.authenticate("Bearer " + key))
    assert same_person(request, hana_session, store) is True
