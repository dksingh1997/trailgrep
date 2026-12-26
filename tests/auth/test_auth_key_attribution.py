"""API keys made in someone else's name: the key acts as its owner, and every record says
who made it."""

import auth_flowlib as flow
import pytest
from auth_flowlib import ADMIN, PASSWORD, Client, error_message
from auth_testlib import PASSWORD as SECRET

from trailgrep.auth import Forbidden, Principal

ANN, BOB = "ann@example.com", "bob@example.com"


def session(auth, username):
    token, principal = auth.login(username, SECRET)
    return principal


# --- in `trailgrep.auth` -----------------------------------------------------------------------


def test_the_principal_of_a_key_says_who_made_it_when_that_is_not_its_owner(auth):
    ann = auth.create_user(ANN, SECRET, roles=["admin"])
    bob = auth.create_user(BOB, SECRET, roles=["analyst"])
    own, _ = auth.keys.create(ann.id, "mine", actor=session(auth, ANN))
    mine = auth.authenticate(authorization="Bearer " + own)
    assert mine.user_id == ann.id and mine.key_created_by is None
    assert mine.audit_actor()["key_created_by"] is None

    planted, record = auth.keys.create(bob.id, "for bob", actor=session(auth, ANN))
    acting = auth.authenticate(authorization="Bearer " + planted)
    assert acting.user_id == bob.id and acting.username == BOB       # it acts as bob
    assert acting.key_created_by == ann.id                            # and ann holds it
    actor = acting.audit_actor()
    assert actor["user_id"] == bob.id and actor["key_id"] == record.id
    assert actor["key_created_by"] == ann.id
    # only a key carries it
    assert Principal("user", user_id=bob.id, key_created_by=ann.id).key_created_by is None


def test_a_key_made_with_a_key_belongs_to_the_person_behind_that_key(auth):
    ann = auth.create_user(ANN, SECRET, roles=["admin"])
    bob = auth.create_user(BOB, SECRET, roles=["admin"])
    first, _ = auth.keys.create(bob.id, "for bob", actor=session(auth, ANN))
    through = auth.authenticate(authorization="Bearer " + first)      # acts as bob, held by ann
    second, record = auth.keys.create(bob.id, "bob's own?", actor=through)
    assert auth.keys.creator_of(record) == ann.id
    assert auth.authenticate(authorization="Bearer " + second).key_created_by == ann.id
    # ...and a key ann makes for herself through bob's key is simply hers
    third, _ = auth.keys.create(ann.id, "back to ann", actor=through)
    assert auth.authenticate(authorization="Bearer " + third).key_created_by is None


def test_a_key_stored_before_the_creator_was_kept_is_resolved_from_who_created_the_record(auth):
    ann = auth.create_user(ANN, SECRET, roles=["admin"])
    bob = auth.create_user(BOB, SECRET, roles=["analyst"])
    key, record = auth.keys.create(bob.id, "old", actor=session(auth, ANN))

    def forget(body):
        body.pop("created_by_user_id", None)
    auth.store.mutate("api_keys", record.id, forget, internal=True)
    old = auth.store.find("api_keys", record.id)
    assert "created_by_user_id" not in old.body and old.created_by == ann.id
    assert auth.keys.creator_of(old) == ann.id
    assert auth.authenticate(authorization="Bearer " + key).key_created_by == ann.id
    # the server's own keys (the bootstrap key) have no person behind them
    boot, made = auth.keys.create(ann.id, "bootstrap")
    assert auth.keys.creator_of(made) is None
    assert auth.authenticate(authorization="Bearer " + boot).key_created_by is None


def test_making_a_key_for_another_person_is_an_audited_action_of_its_own(auth):
    ann = auth.create_user(ANN, SECRET, roles=["admin"])
    bob = auth.create_user(BOB, SECRET, roles=["analyst"])
    robot = auth.create_user("ci-robot", roles=["analyst"])
    auth.store.update("users", robot.id, dict(robot.body, type="service"), actor="system")
    who = session(auth, ANN)
    before = len(auth.store.drain_audit(5000))

    auth.keys.create(ann.id, "own", actor=who)
    auth.keys.create(robot.id, "service account", actor=who)
    events = auth.store.drain_audit(5000)[before:]
    assert "api_key.create_for_other" not in [event["action"] for event in events]

    _, record = auth.keys.create(bob.id, "for bob", actor=who)
    events = [event for event in auth.store.drain_audit(5000)[before:]
              if event["action"] == "api_key.create_for_other"]
    assert len(events) == 1
    event = events[0]
    assert event["actor"]["user_id"] == ann.id and event["outcome"] == "success"
    assert event["detail"]["owner_id"] == bob.id and event["detail"]["owner"] == BOB
    assert event["detail"]["created_by"] == ann.id and event["detail"]["name"] == "for bob"
    assert event["resource"]["id"] == record.id


def test_the_workspace_can_refuse_keys_for_other_people_outright(store):
    from trailgrep.auth import Auth
    auth = Auth(store, {"password_iterations": 1000, "keys_for_other_people": False})
    ann = auth.create_user(ANN, SECRET, roles=["admin"])
    bob = auth.create_user(BOB, SECRET, roles=["analyst"])
    robot = auth.create_user("ci-robot", roles=["analyst"])
    auth.store.update("users", robot.id, dict(robot.body, type="service"), actor="system")
    who = session(auth, ANN)
    with pytest.raises(Forbidden) as refused:
        auth.keys.create(bob.id, "for bob", actor=who)
    assert "another person" in refused.value.message
    assert auth.store.list_all("api_keys", {"user_id": bob.id}) == []
    assert any(event["action"] == "access.denied" for event in auth.store.drain_audit(5000))
    # their own, a service account's, and the server's own work are all still fine
    assert auth.keys.create(ann.id, "own", actor=who)
    assert auth.keys.create(robot.id, "service account", actor=who)
    assert auth.keys.create(bob.id, "by the server")


# --- through the server ---------------------------------------------------------------------


def test_the_key_list_shows_who_made_each_key_by_name_and_id(app, admin, member):
    bob = member(BOB, "analyst")
    own = bob.post("/v1/api-keys", {"name": "mine"}).json_body()
    assert own["created_by_id"] == bob.user_id and own["created_by_name"] == BOB
    assert own["created_by_other"] is False and own["created_by_note"] is None

    planted = admin.post("/v1/api-keys", {"name": "for bob", "user_id": bob.user_id})
    assert planted.status == 201
    shown = planted.json_body()
    assert shown["owner"] == BOB and shown["created_by_id"] == admin.user_id
    assert shown["created_by_name"] == ADMIN and shown["created_by_other"] is True
    assert shown["created_by_note"] == "created by %s" % ADMIN
    # bob sees it in his own list, flagged
    mine = {item["name"]: item for item in bob.get("/v1/api-keys").json_body()["items"]}
    assert set(mine) == {"mine", "for bob"}
    assert mine["for bob"]["created_by_other"] is True
    assert mine["for bob"]["created_by_note"] == "created by %s" % ADMIN
    assert mine["mine"]["created_by_other"] is False
    assert "api_key.create_for_other" in flow.actions(app)
    assert flow.actions(app).count("api_key.create_for_other") == 1

    # requests made with that key are bob's, and the principal knows who holds the key
    caller = Client(app, key=shown["key"])
    assert caller.get("/v1/me").json_body()["user"]["username"] == BOB
    principal = app.auth.authenticate(authorization="Bearer " + shown["key"])
    assert principal.key_created_by == admin.user_id


def test_the_setting_refuses_a_key_for_another_person_through_the_api(app, admin, member):
    bob = member(BOB, "analyst")
    changed = admin.put("/v1/settings/auth", {"value": {"keys_for_other_people": False}})
    assert changed.status == 200, changed.data()
    refused = admin.post("/v1/api-keys", {"name": "for bob", "user_id": bob.user_id})
    assert refused.status == 403 and "another person" in error_message(refused)
    assert [item["name"] for item in bob.get("/v1/api-keys").json_body()["items"]] == []
    assert admin.post("/v1/api-keys", {"name": "own"}).status == 201
    assert bob.post("/v1/api-keys", {"name": "own"}).status == 201
    assert PASSWORD
