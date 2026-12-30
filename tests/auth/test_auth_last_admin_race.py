"""The workspace keeps an administrator whatever is sent at the same moment.

`DELETE /v1/users/{id}` and `PATCH /v1/users/{id}` refuse the change that would leave no
administrator (409 `last_admin`). The look for another administrator and the change are
one store transaction, so two such requests take turns and the second counts who is
left after the first.

Every interleaving here is forced (`auth_racelib`); nothing sleeps.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import ADMIN, Client


@pytest.fixture
def other(app, tmp_path):
    server = race.second_server(app, tmp_path)
    yield server
    race.close_server(server)


@pytest.fixture
def people(admin, member):
    """Mona may manage users and is not an administrator."""
    made = admin.post("/v1/roles", {"name": "people",
                                    "permissions": ["users:read", "users:manage"]})
    assert made.status == 201, made.data()
    return member("mona@example.com", "people")


def refused_as_last(response):
    assert (response.status, flow.error_code(response)) == (409, "last_admin"), \
        response.data()


def test_one_at_a_time_the_last_administrator_cannot_be_deleted(app, admin, member, people):
    bea = member("bea@example.com", "admin")
    assert admin.delete("/v1/users/%s" % bea.user_id).status == 200
    refused_as_last(people.delete("/v1/users/%s" % admin.user_id))
    assert race.administrators(app) == [ADMIN]


def test_two_deletions_at_once_leave_an_administrator(app, admin, member, people,
                                                      monkeypatch):
    """Mona deletes the two administrators with two requests sent together. The second
    is answered in full right before the first takes the write lock."""
    bea = member("bea@example.com", "admin")
    assert race.administrators(app) == ["bea@example.com", ADMIN]
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        second=people.delete("/v1/users/%s" % bea.user_id)))

    first = people.delete("/v1/users/%s" % admin.user_id)

    assert gap["ran"] and answers["second"].status == 200, answers["second"].data()
    refused_as_last(first)
    assert race.administrators(app) == [ADMIN]
    # nobody who is left could have given the role back
    assert people.patch("/v1/users/%s" % people.user_id, {"roles": ["admin"]}).status == 403


def test_a_deletion_cannot_pass_one_that_holds_the_write_lock(app, admin, member, people,
                                                              other, monkeypatch):
    """The first deletion has looked for another administrator and is about to delete.
    The second, through another server process, cannot decide meanwhile: it is told to
    try again, and when it does it counts who is left."""
    bea = member("bea@example.com", "admin")
    second = race.on(other, people)
    answers = {}
    gap = race.inside(monkeypatch, app.auth, "delete_user", lambda: answers.update(
        second=second.delete("/v1/users/%s" % bea.user_id)))

    first = people.delete("/v1/users/%s" % admin.user_id)

    assert gap["ran"] and first.status == 200, first.data()
    assert (answers["second"].status, flow.error_code(answers["second"])) == (503, "busy")
    assert race.administrators(app) == ["bea@example.com"]
    refused_as_last(second.delete("/v1/users/%s" % bea.user_id))
    assert race.administrators(other) == ["bea@example.com"]


def test_two_administrators_deleting_each_other_do_not_reopen_first_run_setup(
        app, admin, member, monkeypatch):
    """With the last two people gone, anybody who reaches the server could create "the
    first administrator" again, over every index, rule and key that is still stored."""
    bea = member("bea@example.com", "admin")
    answers = {}
    gap = race.at_the_door(monkeypatch, app, lambda: answers.update(
        second=bea.delete("/v1/users/%s" % admin.user_id)))

    first = admin.delete("/v1/users/%s" % bea.user_id)

    # Bea's request was answered first, so the one who is left is Bea. The other
    # request comes from an account that is gone by its turn, and is not let through.
    assert gap["ran"] and answers["second"].status == 200, answers["second"].data()
    assert first.status == 401, first.data()
    assert race.administrators(app) == ["bea@example.com"]
    status = Client(app, ip="127.0.0.1").get("/v1/auth/status").json_body()
    assert (app.store.count("users"), status["setup_required"]) == (1, False)


def test_each_of_two_administrators_deletes_the_other_inside_the_others_turn(
        app, admin, member, other, monkeypatch):
    bea = member("bea@example.com", "admin")
    second = race.on(other, bea)
    answers = {}
    gap = race.inside(monkeypatch, app.auth, "delete_user", lambda: answers.update(
        second=second.delete("/v1/users/%s" % admin.user_id)))

    first = admin.delete("/v1/users/%s" % bea.user_id)

    assert gap["ran"] and first.status == 200, first.data()
    assert answers["second"].status == 503, answers["second"].data()
    assert second.delete("/v1/users/%s" % admin.user_id).status == 401   # Bea is gone
    assert race.administrators(app) == [ADMIN]
    assert app.auth.setup_required() is False and app.store.count("users") == 1


def test_a_deletion_that_waits_for_a_disabling_counts_who_is_left(app, admin, member,
                                                                  people, monkeypatch):
    """One administrator is being disabled; the deletion of the other waits for the
    write lock (a thread of its own, the store's usual patience) and then looks."""
    bea = member("bea@example.com", "admin")
    reached = race.at_the_write_lock(monkeypatch, app.store, "second")
    second = race.on(app, people)
    started = {}

    def gap():
        started["thread"], started["answers"] = race.on_a_thread(
            "second", lambda: second.delete("/v1/users/%s" % bea.user_id))
        assert reached.wait(race.WAIT)

    gap_state = race.inside(monkeypatch, app.auth, "disable_user", gap)
    first = people.patch("/v1/users/%s" % admin.user_id, {"active": False})
    race.ended(started["thread"])

    assert gap_state["ran"] and first.status == 200, first.data()
    refused_as_last(started["answers"]["got"])
    assert race.administrators(app) == ["bea@example.com"]


def test_a_user_who_became_the_only_administrator_meanwhile_is_not_disabled(
        app, admin, member, people, monkeypatch):
    """`PATCH /v1/users/{id}` asks whether the user is an administrator of the record
    as it is inside its transaction. Uma was no administrator when the request to
    disable her was sent; by its turn she is the only one."""
    uma = member("uma@example.com", "analyst")

    def gap():
        assert admin.patch("/v1/users/%s" % uma.user_id,
                           {"roles": ["admin"]}).status == 200
        assert uma.patch("/v1/users/%s" % admin.user_id,
                         {"roles": ["analyst"]}).status == 200

    state = race.at_the_door(monkeypatch, app, gap)
    refused_as_last(people.patch("/v1/users/%s" % uma.user_id, {"active": False}))
    assert state["ran"] and race.administrators(app) == ["uma@example.com"]


def test_a_user_deleted_meanwhile_answers_not_found(app, admin, member, monkeypatch):
    bea = member("bea@example.com", "analyst")
    state = race.at_the_door(monkeypatch, app, lambda: admin.delete(
        "/v1/users/%s" % bea.user_id))
    gone = admin.delete("/v1/users/%s" % bea.user_id)
    assert state["ran"] and gone.status == 404, gone.data()
    assert [event["action"] for event in flow.audit_events(app)].count("user.delete") == 1


def test_your_own_account_and_an_unknown_one_are_refused_as_before(app, admin):
    own = admin.delete("/v1/users/%s" % admin.user_id)
    assert (own.status, flow.error_code(own)) == (409, "self_change")
    assert admin.delete("/v1/users/usr_nobody").status == 404
    assert race.administrators(app) == [ADMIN]
