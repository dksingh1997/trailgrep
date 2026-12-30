"""A request that is refused inside its one transaction leaves its audit event, and
nothing else.

`PATCH /v1/users/{id}`, `PUT /v1/roles/{id}` and `PUT /v1/service-accounts/{id}` read,
decide and write in one store transaction. When a request is refused part of the way,
what it had written is undone. The event that says who asked for what, and why it was
refused, is not undone with it.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import PASSWORD, Client

from trailgrep.auth.errors import GrantExceedsOwn
from trailgrep.auth.rbac import Principal
from trailgrep.store import ValidationError

CODE = "grant_exceeds_own_rights"
MANAGE = ["users:read", "users:manage", "keys:read", "keys:manage", "query:run",
          "indexes:read"]
NEW_PASSWORD = "an entirely new pass phrase"


@pytest.fixture
def manager(admin, member):
    """Mia may manage users, roles and keys and may search, and nothing else."""
    for name, permissions in (("manager", MANAGE), ("searcher", ["query:run", "indexes:read"])):
        made = admin.post("/v1/roles", {"name": name, "permissions": permissions,
                                        "indexes": ["*"]})
        assert made.status == 201, made.data()
    return member("mia@example.com", "manager")


def code(response):
    return response.status, flow.error_code(response)


def denials(app):
    return [event for event in flow.audit_events(app) if event["action"] == "access.denied"]


def detailed(app):
    """The events the ceiling writes for a refusal: what was asked and why not."""
    return [event for event in denials(app) if "why" in event.get("detail", {})]


def by_the_server(app):
    """The event the server writes for a request it answered 403."""
    return [event for event in denials(app) if event.get("detail", {}).get("status") == 403]


def changes_of(app, ident):
    """The events of the changes that were made to one user record."""
    return [event for event in flow.audit_events(app) if event["action"] == "user.update"
            and (event.get("resource") or {}).get("id") == ident]


def roles_of(admin, ident):
    return admin.get("/v1/users/%s" % ident).json_body()["roles"]


# --- PATCH /v1/users/{id} -------------------------------------------------------------------


def test_a_refused_change_of_roles_is_in_the_audit_log_with_its_reason(app, admin, manager,
                                                                      member):
    ann = member("ann@example.com", "analyst")
    refused = manager.patch("/v1/users/%s" % ann.user_id, {"roles": ["analyst", "admin"]})
    assert code(refused) == (403, CODE), refused.data()
    assert roles_of(admin, ann.user_id) == ["analyst"]
    events = detailed(app)
    assert len(events) == 1
    event = events[0]
    assert event["outcome"] == "denied" and event["actor"]["name"] == "mia@example.com"
    assert event["resource"] == {"kind": "users", "id": ann.user_id}
    assert event["detail"]["reason"] == "grant exceeds the caller's own rights"
    assert event["detail"]["role"] == "admin" and event["detail"]["permissions"]
    assert event["detail"]["what"] == "give ann@example.com the roles admin"
    assert "permissions you do not hold" in event["detail"]["why"]
    assert len(by_the_server(app)) == 1                    # as for every answer 403


def test_a_refused_password_undoes_the_rest_of_the_request_and_is_audited(app, admin,
                                                                         manager):
    """The body changes the administrator's email address and password. The address is
    written first, then the ceiling refuses the password: nothing may be left of the
    address, and the refusal may not go the same way."""
    before = admin.get("/v1/users/%s" % admin.user_id).json_body()
    written = len(changes_of(app, admin.user_id))
    refused = manager.patch("/v1/users/%s" % admin.user_id,
                            {"email": "mine@example.com", "password": NEW_PASSWORD})
    assert code(refused) == (403, CODE), refused.data()
    after = admin.get("/v1/users/%s" % admin.user_id).json_body()        # still signed in
    assert (after["email"], after["version"]) == (before["email"], before["version"])
    assert Client(app).login(flow.ADMIN).status == 200                   # the old password
    assert Client(app).login(flow.ADMIN, NEW_PASSWORD).status == 401
    assert len(changes_of(app, admin.user_id)) == written                # no change, no event
    events = detailed(app)
    assert len(events) == 1 and events[0]["actor"]["name"] == "mia@example.com"
    assert events[0]["resource"] == {"kind": "users", "id": admin.user_id}
    assert events[0]["detail"]["what"].startswith("set the password of %s" % flow.ADMIN)
    assert len(by_the_server(app)) == 1


def test_a_role_given_in_a_request_that_is_then_refused_is_not_given(app, admin, manager,
                                                                    member):
    """`searcher` is within what Mia may give, and Ann holds more than Mia: the role
    is written, the password is refused, and Ann must not keep the role."""
    ann = member("ann@example.com", "analyst")
    refused = manager.patch("/v1/users/%s" % ann.user_id,
                            {"roles": ["analyst", "searcher"], "password": NEW_PASSWORD})
    assert code(refused) == (403, CODE), refused.data()
    assert roles_of(admin, ann.user_id) == ["analyst"]
    assert ann.get("/v1/me").status == 200                               # not signed out
    assert len(detailed(app)) == 1 and len(by_the_server(app)) == 1


def test_a_refusal_that_is_not_the_ceilings_is_audited_after_an_undone_write(app, admin):
    """A service account has no password: 403 `service_account`. The email address of
    the same body was written before that and is undone, and with it the event that
    told the server the request was audited already."""
    made = admin.post("/v1/service-accounts", {"name": "ci-deploy", "roles": ["analyst"]})
    assert made.status == 201, made.data()
    ident = made.json_body()["id"]
    written = len(changes_of(app, ident))
    refused = admin.patch("/v1/users/%s" % ident,
                          {"email": "robot@example.com", "password": NEW_PASSWORD})
    assert code(refused) == (403, "service_account"), refused.data()
    assert admin.get("/v1/users/%s" % ident).json_body().get("email") is None
    assert len(changes_of(app, ident)) == written
    events = by_the_server(app)
    assert len(events) == 1 and events[0]["actor"]["name"] == flow.ADMIN
    assert events[0]["resource"] == {"id": ident}
    # a request that is not refused is still audited once, by its change
    assert admin.patch("/v1/users/%s" % ident, {"email": "robot@example.com"}).status == 200
    assert len(changes_of(app, ident)) == written + 1 and len(by_the_server(app)) == 1


def test_a_refusal_that_only_the_turn_of_the_request_brings_is_audited(app, admin, manager,
                                                                      member, monkeypatch):
    """Sam holds no more than Mia, so she may set his password. An administrator makes
    him an analyst at that moment: by her turn he holds more than she does."""
    sam = member("sam@example.com", "searcher")
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(raised=admin.patch(
        "/v1/users/%s" % sam.user_id, {"roles": ["searcher", "analyst"]})))

    refused = manager.patch("/v1/users/%s" % sam.user_id, {"password": NEW_PASSWORD})

    assert gap["ran"] and answers["raised"].status == 200, answers["raised"].data()
    assert code(refused) == (403, CODE), refused.data()
    assert Client(app).login("sam@example.com").status == 200            # the old password
    events = detailed(app)
    assert len(events) == 1 and events[0]["detail"]["role"] == "analyst"
    assert events[0]["resource"] == {"kind": "users", "id": sam.user_id}


def test_a_refusal_through_another_server_process_is_in_the_same_log(app, admin, manager,
                                                                    member, tmp_path):
    ann = member("ann@example.com", "analyst")
    other = race.second_server(app, tmp_path)
    try:
        refused = race.on(other, manager).patch(
            "/v1/users/%s" % ann.user_id, {"roles": ["analyst", "searcher"],
                                           "password": NEW_PASSWORD})
    finally:
        race.close_server(other)
    assert code(refused) == (403, CODE), refused.data()
    assert roles_of(admin, ann.user_id) == ["analyst"]
    assert len(detailed(app)) == 1 and len(by_the_server(app)) == 1


def test_an_empty_change_and_a_change_within_the_ceiling_write_no_refusal(app, admin, manager,
                                                                         member):
    sam = member("sam@example.com", "searcher")
    assert manager.patch("/v1/users/%s" % sam.user_id, {}).status == 200
    assert manager.patch("/v1/users/%s" % sam.user_id,
                         {"roles": ["searcher"], "password": NEW_PASSWORD,
                          "email": "sam@example.com"}).status == 200
    assert denials(app) == []
    assert Client(app).login("sam@example.com", NEW_PASSWORD).status == 200


# --- the other requests that decide in one transaction --------------------------------------


def test_a_refused_role_and_a_refused_service_account_keep_their_events(app, admin, manager):
    made = admin.post("/v1/service-accounts", {"name": "ci-deploy", "roles": ["searcher"]})
    assert made.status == 201, made.data()
    ident = made.json_body()["id"]
    role = manager.put("/v1/roles/searcher", {"permissions": ["*"], "indexes": ["*"]})
    account = manager.put("/v1/service-accounts/%s" % ident,
                          {"roles": ["searcher", "admin"], "description": "more"})
    assert code(role) == (403, CODE) and code(account) == (403, CODE)
    events = detailed(app)
    assert [event["resource"] for event in events] == [
        {"kind": "roles", "id": "searcher"}, {"kind": "users", "id": ident}]
    assert len(by_the_server(app)) == 2
    assert admin.get("/v1/roles/searcher").json_body()["permissions"] != ["*"]
    now = admin.get("/v1/service-accounts/%s" % ident).json_body()
    assert (now["roles"], now["description"]) == (["searcher"], "")


# --- GrantCeiling.deciding, without a server ------------------------------------------------


@pytest.fixture
def weak(auth):
    """A person who holds `reader`, as the ceiling sees a caller."""
    user = auth.create_user("weak@example.com", PASSWORD, roles=["reader"])
    return Principal("user", user_id=user.id, username="weak@example.com")


STRONG = {"name": "strong", "permissions": ["rules:write"], "indexes": ["*"]}


def refusals(auth):
    return [event for event in auth.store.drain_audit(5000)
            if event["action"] == "access.denied"]


def test_deciding_undoes_the_block_and_keeps_the_one_event(auth, weak):
    with pytest.raises(GrantExceedsOwn) as caught:
        with auth.ceiling.deciding():
            auth.store.set_setting("written-first", 1)
            auth.ceiling.check(weak, [STRONG], "do this", target={"kind": "roles", "id": "x"})
            auth.store.set_setting("never-reached", 1)
    assert caught.value.code == CODE and "audit" not in caught.value.to_dict()["error"]
    assert auth.store.get_setting("written-first") is None
    events = refusals(auth)
    assert len(events) == 1 and events[0]["detail"]["what"] == "do this"
    assert events[0]["resource"] == {"kind": "roles", "id": "x"}
    # the write lock is free again, and a block that is not refused is committed
    with auth.ceiling.deciding():
        auth.store.set_setting("written-first", 2)
        auth.ceiling.check(Principal.system(), [STRONG], "do this")
    assert auth.store.get_setting("written-first") == 2 and len(refusals(auth)) == 1


def test_deciding_inside_deciding_leaves_one_event(auth, weak):
    with pytest.raises(GrantExceedsOwn):
        with auth.ceiling.deciding():
            auth.store.set_setting("outer", 1)
            with auth.ceiling.deciding():
                auth.store.set_setting("inner", 1)
                auth.ceiling.check(weak, [STRONG], "do this")
    assert auth.store.get_setting("outer") is None and auth.store.get_setting("inner") is None
    assert len(refusals(auth)) == 1


def test_a_refusal_the_block_handles_itself_is_kept_with_what_the_block_wrote(auth, weak):
    with auth.ceiling.deciding():
        try:
            auth.ceiling.check(weak, [STRONG], "do this")
        except GrantExceedsOwn:
            auth.store.set_setting("instead", 1)
    assert auth.store.get_setting("instead") == 1 and len(refusals(auth)) == 1


def test_any_other_error_undoes_everything(auth, weak):
    with pytest.raises(ValidationError):
        with auth.ceiling.deciding():
            auth.store.set_setting("written-first", 1)
            try:
                auth.ceiling.check(weak, [STRONG], "do this")
            except GrantExceedsOwn:
                pass
            raise ValidationError("something else is wrong")
    assert auth.store.get_setting("written-first") is None and refusals(auth) == []
    with auth.ceiling.deciding():                      # nothing to decide: nothing happens
        pass
    assert refusals(auth) == []


def test_inside_a_plain_transaction_the_event_lasts_as_long_as_that_transaction(auth, weak):
    with auth.store.transaction():
        auth.store.set_setting("around", 1)
        with pytest.raises(GrantExceedsOwn):
            with auth.ceiling.deciding():
                auth.store.set_setting("inside", 1)
                auth.ceiling.check(weak, [STRONG], "do this")
    assert auth.store.get_setting("around") == 1 and auth.store.get_setting("inside") is None
    assert len(refusals(auth)) == 1
