"""An API key is made on what is stored at the moment it is written.

Making a key asks a number of things: is the session of its maker good, may a key be
made for another person here, which roles does its owner hold, may the maker hand
those out, how long may a key live. All of them used to be asked before the key was
written, each on a read of its own, and the key was then written whatever had changed
since. A key outlives all of that: the session, the setting, the role.

Now they are asked in the transaction that writes the key. Whatever changes one of
them is a write as well, so the two take turns. The tests answer the change in full
right before the request for the key takes its turn (`auth_racelib.at_the_door`), or
try it from another server process while the key is being made; nothing sleeps.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import Client

from trailgrep.store.records import parse_timestamp

MONA, ANN = "mona@example.com", "ann@example.com"
DESK = {"name": "desk", "permissions": ["users:read", "users:manage", "keys:read",
                                        "keys:manage", "settings:read", "settings:write"]}
LOOKUP = {"name": "lookup", "permissions": ["users:read", "keys:read", "settings:read"]}
DAY = 86400


def ok(response, status=(200, 201)):
    assert response.status in status, response.data()
    return response.json_body()


@pytest.fixture
def mona(admin, member):
    """Mona may manage keys and users; Ann, whom she makes keys for, may look."""
    for role in (DESK, LOOKUP):
        ok(admin.post("/v1/roles", role))
    client = member(MONA, "desk")
    client.ann = flow.new_user(admin, ANN, "lookup")
    return client


def auth_setting(admin, **values):
    return lambda: admin.put("/v1/settings/auth", {"value": values})


def keys_of(app, user_id):
    return app.auth.keys.list_for(user_id)


def denials(app, since=0):
    return [event["detail"].get("reason") for event in flow.audit_events(app)[since:]
            if event["action"] == "access.denied"]


def waited(monkeypatch, app, change):
    """Answer `change()` in full right before the next request takes the write lock."""
    seen = {}

    def gap():
        seen["events"] = len(flow.audit_events(app))
        seen["answer"] = change()

    seen["state"] = race.at_the_door(monkeypatch, app, gap)
    return seen


def happened(seen):
    assert seen["state"]["ran"] and seen["answer"].status == 200, seen["answer"].data()


def test_control_the_keys_these_tests_ask_for_are_made_when_nothing_changes(app, mona):
    own = ok(mona.post("/v1/api-keys", {"name": "mine", "roles": ["desk"],
                                        "expires_in_days": 300}))
    assert own["roles"] == ["desk"]
    other = ok(mona.post("/v1/api-keys", {"name": "for ann", "user_id": mona.ann}))
    assert other["roles"] == ["lookup"] and other["created_by_other"] is True


def test_keys_for_other_people_turned_off_while_the_request_waited(app, admin, mona,
                                                                   monkeypatch):
    seen = waited(monkeypatch, app, auth_setting(admin, keys_for_other_people=False))

    answer = mona.post("/v1/api-keys", {"name": "for ann", "user_id": mona.ann})

    happened(seen)
    made = len(keys_of(app, mona.ann))
    assert (answer.status, flow.error_code(answer), made) == (403, "forbidden", 0), (
        "the workspace stopped allowing keys for other people (PUT answered 200). The "
        "request for a key for %s that waited then answered %d: %d key(s) stored"
        % (ANN, answer.status, made))
    # The refusal says why, once, although the transaction it was decided in is undone.
    assert denials(app, seen["events"]).count("keys_for_other_people is off") == 1


def test_two_step_sign_in_required_while_the_request_waited(app, admin, mona, monkeypatch):
    """The workspace starts to require two-step sign-in. Mona's session has only her
    password behind it; it is no longer good, and it makes no key that would be."""
    seen = waited(monkeypatch, app, auth_setting(admin, require_mfa=True))

    answer = mona.post("/v1/api-keys", {"name": "mine"})

    happened(seen)
    made = len(keys_of(app, mona.user_id))
    assert (answer.status, made) == (401, 0), (
        "two-step sign-in became required (PUT answered 200). The request for a key "
        "from a session that never passed it then answered %d: %d key(s) stored"
        % (answer.status, made))
    assert mona.get("/v1/me").status == 401


@pytest.mark.parametrize("asked,expected", [(["desk"], (400, 0, None)),
                                            (None, (201, 1, ["lookup"]))],
                         ids=["roles named", "roles left out"])
def test_a_role_taken_from_the_owner_while_the_request_waited_is_not_carried(
        app, admin, mona, monkeypatch, asked, expected):
    """A key carries a subset of the roles its owner holds; left out, all of them. Which
    those are is read when the key is written."""
    seen = waited(monkeypatch, app, lambda: admin.patch(
        "/v1/users/%s" % mona.user_id, {"roles": ["lookup"]}))
    body = {"name": "mine"}
    if asked is not None:
        body["roles"] = asked

    answer = mona.post("/v1/api-keys", body)

    happened(seen)
    made = keys_of(app, mona.user_id)
    carried = made[0].body["roles"] if made else None
    assert (answer.status, len(made), carried) == expected, (
        "the role desk was taken from %s (PATCH answered 200). Her request for a key "
        "that waited then answered %d: %d key(s) stored, carrying %s"
        % (MONA, answer.status, len(made), carried))
    if answer.status == 400:
        assert answer.json_body()["error"]["field"] == "roles"


@pytest.mark.parametrize("asked,expected", [(300, (400, None)), (None, (201, 30))],
                         ids=["a life named", "a life left out"])
def test_a_shorter_longest_life_set_while_the_request_waited_holds_for_the_key(
        app, admin, mona, monkeypatch, asked, expected):
    seen = waited(monkeypatch, app, auth_setting(admin, api_key_max_days=30))
    body = {"name": "mine"}
    if asked is not None:
        body["expires_in_days"] = asked

    answer = mona.post("/v1/api-keys", body)

    happened(seen)
    made = keys_of(app, mona.user_id)
    expires = made[0].body.get("expires_at") if made else None
    days = None if expires is None else round((parse_timestamp(expires) - app.now()) / DAY)
    assert (answer.status, days) == expected, (
        "keys were limited to 30 days (PUT answered 200). The request for a key that "
        "waited then answered %d: %d key(s) stored, good for %s days"
        % (answer.status, len(made), "unlimited" if made and days is None else days))


def test_what_the_maker_may_hand_out_is_asked_when_the_key_is_written(app, admin, mona,
                                                                    monkeypatch):
    """Mona makes a key for Ann that carries `lookup`, which she may hand out because
    her own role gives all of it. Her role is narrowed meanwhile."""
    narrower = [name for name in DESK["permissions"] if name != "settings:read"]
    seen = waited(monkeypatch, app, lambda: admin.put(
        "/v1/roles/desk", {"permissions": narrower}))

    answer = mona.post("/v1/api-keys", {"name": "for ann", "user_id": mona.ann})

    happened(seen)
    made = len(keys_of(app, mona.ann))
    assert (answer.status, flow.error_code(answer), made) == (
        403, "grant_exceeds_own_rights", 0), (
        "settings:read was taken out of the role of %s (PUT answered 200). Her request "
        "for a key for %s that carries it then answered %d: %d key(s) stored"
        % (MONA, ANN, answer.status, made))
    assert denials(app, seen["events"]).count("grant exceeds the caller's own rights") == 1


@pytest.mark.parametrize("gone,expected", [
    (lambda admin, ident: admin.patch("/v1/users/%s" % ident, {"active": False}), 400),
    (lambda admin, ident: admin.delete("/v1/users/%s" % ident), 404),
], ids=["disabled", "deleted"])
def test_an_owner_who_is_gone_when_the_key_is_written_gets_none(app, admin, mona,
                                                              monkeypatch, gone, expected):
    seen = waited(monkeypatch, app, lambda: gone(admin, mona.ann))

    answer = mona.post("/v1/api-keys", {"name": "for ann", "user_id": mona.ann})

    happened(seen)
    assert (answer.status, len(keys_of(app, mona.ann))) == (expected, 0), answer.data()


def test_another_server_process_waits_while_a_key_is_decided(app, admin, mona,
                                                           monkeypatch, tmp_path):
    """The other side of it: while the key is being decided, nobody else changes what
    it is decided on. A second server on the same data directory that tries to take
    the role from Mona, or to change the settings for keys, is told to try again; when
    it does, the key is there and carries on what it carries."""
    other = race.second_server(app, tmp_path)
    try:
        elsewhere = race.on(other, admin)
        attempts = {
            "roles": lambda: elsewhere.patch("/v1/users/%s" % mona.user_id,
                                             {"roles": ["lookup"]}),
            "setting": lambda: elsewhere.put("/v1/settings/auth",
                                             {"value": {"self_service_keys": False}})}
        during = {}
        state = race.inside(
            monkeypatch, app.auth.keys, "_expiry",
            lambda: during.update({name: attempt().status
                                   for name, attempt in attempts.items()}))

        answer = mona.post("/v1/api-keys", {"name": "mine"})

        assert state["ran"] and answer.status == 201, answer.data()
        assert during == {"roles": 503, "setting": 503}, (
            "while the key of %s was being made, another server process changed what it "
            "was decided on: %s" % (MONA, during))
        assert {name: attempt().status for name, attempt in attempts.items()} == {
            "roles": 200, "setting": 200}
        # The key was made on the roles she held; they are worked out live, so it gives
        # her what she holds now and nothing of the role that was taken away.
        assert ok(answer)["roles"] == ["desk"]
        assert "keys:manage" not in race.permissions(Client(app, key=ok(answer)["key"]))
    finally:
        race.close_server(other)
