"""An API key is decided (is its owner active, may its maker hand out these roles) and
written in one store transaction. An owner who is disabled or deleted at that moment
has every key revoked, and the key that was under way must not be there afterwards.

Disabling and deleting a user are transactions as well, so the two take turns, and
there are two orders. Either the other change is answered in full right before the
request for the key takes its turn: the key is then not made. Or the key is being
made: the other change, tried from another server process on the same data directory,
is told that the store is busy and has changed nothing; when it is sent again it finds
the key and revokes it. In neither order is a key left for an owner who is gone.

Nothing sleeps: the other change runs inside a hook of the request for the key
(`auth_racelib`)."""

import auth_racelib as race
import pytest
from auth_flowlib import PASSWORD, Client

from trailgrep.auth import Auth
from trailgrep.store import BusyError, Store

FAST = {"password_iterations": 1000}                # as the `auth` fixture has it
SECRET = "test-secret-key-for-unit-tests-only"      # the key of the `store` fixture


def waiting(wait=True):
    return bool(wait)


def keys_of(app, user_id):
    return app.store.list_all("api_keys", {"user_id": user_id})


def test_a_key_made_while_its_owner_is_disabled_does_not_come_back(
        app, admin, member, monkeypatch):
    """Ann's session asks for a new API key at the moment an administrator disables her
    account, and the disabling has its turn first: she was active when the request was
    let in, and is not when the key would be written. Disabling revokes every key, and
    revoked keys do not come back."""
    ann = member("ann@example.com", "analyst")
    seen = {}
    state = race.at_the_door(monkeypatch, app, lambda: seen.update(
        disabled=admin.patch("/v1/users/%s" % ann.user_id, {"active": False})))

    made = ann.post("/v1/api-keys", {"name": "laptop"})

    assert state["ran"] and seen["disabled"].status == 200, seen["disabled"].data()
    assert made.status == 401 and "key" not in (made.json_body() or {}), made.data()
    assert keys_of(app, ann.user_id) == []
    # Weeks later the account is turned on again: nothing of before works.
    assert admin.patch("/v1/users/%s" % ann.user_id, {"active": True}).status == 200
    assert keys_of(app, ann.user_id) == []


def test_a_key_that_is_being_made_is_there_for_the_disabling_to_revoke(
        app, admin, member, monkeypatch, tmp_path):
    """The other order: the owner was looked at and found active, and the key is not
    stored yet. The disabling cannot run in that gap. It is refused, and when it is
    sent again the key is there to be revoked with the others."""
    ann = member("ann@example.com", "analyst")
    other = race.second_server(app, tmp_path)
    try:
        elsewhere = race.on(other, admin)
        seen = {}
        state = race.inside(
            monkeypatch, app.auth.ceiling, "check_role_names",
            lambda: seen.update(during=elsewhere.patch(
                "/v1/users/%s" % ann.user_id, {"active": False})), after=True)

        made = ann.post("/v1/api-keys", {"name": "laptop"})

        assert state["ran"] and made.status == 201, made.data()
        assert seen["during"].status == 503, (
            "between the look at the owner and the write of the key, another server "
            "process disabled the owner: answered %d" % seen["during"].status)
        assert len(keys_of(app, ann.user_id)) == 1
        key = Client(app, key=made.json_body()["key"])
        assert key.get("/v1/me").status == 200

        again = elsewhere.patch("/v1/users/%s" % ann.user_id, {"active": False})
        assert again.status == 200, again.data()
        assert keys_of(app, ann.user_id) == [] and key.get("/v1/me").status == 401
        # Weeks later the account is turned on again: nothing of before works.
        assert admin.patch("/v1/users/%s" % ann.user_id, {"active": True}).status == 200
        assert keys_of(app, ann.user_id) == [] and key.get("/v1/me").status == 401
    finally:
        race.close_server(other)


def test_a_key_for_an_account_deleted_meanwhile_is_not_stored(auth, store, monkeypatch):
    """The same with a deletion that has its turn first: no key is left behind for an
    account that is gone."""
    ann = auth.create_user("ann@example.com", PASSWORD, roles=["analyst"])
    state = race.inside(monkeypatch, store, "transaction",
                        lambda: auth.delete_user(ann.id), when=waiting)

    with pytest.raises(Exception) as caught:
        auth.keys.create(ann.id, "laptop")

    assert state["ran"]
    assert getattr(caught.value, "status", None) == 404, caught.value
    assert store.list_all("api_keys") == []


def test_a_key_that_is_being_made_is_there_for_the_deletion_to_take_with_it(
        auth, store, monkeypatch):
    """The other order, with a second process on the same database file: the deletion
    cannot run between the look at the owner and the write of the key."""
    ann = auth.create_user("ann@example.com", PASSWORD, roles=["analyst"])
    second = Store(store.path, env={"TRAILGREP_SECRET_KEY": SECRET}, clock=store.clock,
                   busy_timeout=0.0)
    try:
        elsewhere = Auth(second, FAST)
        seen = {}

        def gap():
            try:
                elsewhere.delete_user(ann.id)
                seen["during"] = "deleted"
            except BusyError:
                seen["during"] = "busy"

        state = race.inside(monkeypatch, auth.ceiling, "check_role_names", gap, after=True)

        key, record = auth.keys.create(ann.id, "laptop")

        assert state["ran"] and seen["during"] == "busy", (
            "between the look at the owner and the write of the key, another process "
            "deleted the owner: %s" % seen["during"])
        assert [found.id for found in store.list_all("api_keys")] == [record.id]
        elsewhere.delete_user(ann.id)
        assert store.list_all("api_keys") == [] and store.find("users", ann.id) is None
    finally:
        second.close()
