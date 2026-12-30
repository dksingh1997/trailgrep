"""An API key is checked first (is its owner active, may its maker hand out these
roles) and written afterwards. An owner who is disabled or deleted in between has had
every key revoked by then, and the key that was under way must not be written after
that.

The request is stopped between the look at the owner and the write, and the other change
runs entirely inside that gap. Nothing sleeps."""

import threading

import pytest
from auth_flowlib import PASSWORD

WAIT = 30


def start(name, call):
    """Run `call` on a thread called `name`. Returns (thread, answers); the answer is
    under `result`, or what it raised under `error`."""
    answers = {}

    def run():
        try:
            answers["result"] = call()
        except Exception as err:  # noqa: BLE001 - the test looks at what it was
            answers["error"] = err

    thread = threading.Thread(name=name, target=run)
    thread.start()
    return thread, answers


def finish(thread):
    thread.join(WAIT)
    assert not thread.is_alive()


def test_a_key_made_while_its_owner_is_disabled_does_not_come_back(
        app, admin, member, monkeypatch):
    """Ann's session asks for a new API key at the moment an administrator disables her
    account: the owner was active when the request looked, and the key is not stored
    yet. Disabling revokes every key, and revoked keys do not come back."""
    ann = member("ann@example.com", "analyst")
    real = app.auth.ceiling.check_role_names
    checked, go = threading.Event(), threading.Event()

    def check_role_names(*args, **kwargs):
        result = real(*args, **kwargs)
        if threading.current_thread().name == "minter":
            checked.set()                    # the owner was active a moment ago
            assert go.wait(WAIT)
        return result

    monkeypatch.setattr(app.auth.ceiling, "check_role_names", check_role_names)
    thread, answers = start("minter", lambda: ann.post("/v1/api-keys", {"name": "laptop"}))
    assert checked.wait(WAIT)

    disabled = admin.patch("/v1/users/%s" % ann.user_id, {"active": False})
    assert disabled.status == 200, disabled.data()
    go.set()
    finish(thread)
    monkeypatch.setattr(app.auth.ceiling, "check_role_names", real)

    made = answers["result"]
    assert made.status != 201 and "key" not in (made.json_body() or {}), made.data()
    assert app.store.list_all("api_keys", {"user_id": ann.user_id}) == []
    # Weeks later the account is turned on again: nothing of before works.
    assert admin.patch("/v1/users/%s" % ann.user_id, {"active": True}).status == 200
    assert app.store.list_all("api_keys", {"user_id": ann.user_id}) == []


def test_a_key_for_an_account_deleted_meanwhile_is_not_stored(auth, store, monkeypatch):
    """The same gap with a deletion: no key is left behind for an account that is gone."""
    ann = auth.create_user("ann@example.com", PASSWORD, roles=["analyst"])
    real = auth.ceiling.check_role_names

    def check_role_names(*args, **kwargs):
        result = real(*args, **kwargs)
        auth.delete_user(ann.id)             # entirely inside the gap
        return result

    monkeypatch.setattr(auth.ceiling, "check_role_names", check_role_names)
    with pytest.raises(Exception) as caught:
        auth.keys.create(ann.id, "laptop")
    assert getattr(caught.value, "status", None) == 404, caught.value
    assert store.list_all("api_keys") == []
