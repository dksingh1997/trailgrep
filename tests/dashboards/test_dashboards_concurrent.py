"""Two requests on one dashboard at the same moment, through the whole server.

Taking ownership and deleting look at the stored dashboard (may this caller see it,
who owns it) and then write. Both happen under the store's write lock, so they are
decided on the dashboard as it is stored at that moment. A change of the dashboard
itself names the version it was made from, and is refused with a 409 when the
dashboard has moved since.

Every test stops the first request when it has read the dashboard and not yet written
it, starts the second, and lets the first go on when the second has finished or has
found the write lock taken (`dashboards_racelib`). Each test runs twice: with two
requests in one server process, and with two server processes on one data directory.
"""

import dashboards_racelib as racelib
import dashboards_sharelib as lib
import pytest


@pytest.fixture(params=[1, 2], ids=["two requests in one process",
                                    "two processes on one data directory"])
def world(request, tmp_path):
    made = racelib.World(tmp_path, request.param, "dashboards")
    yield made
    made.close()


def test_two_who_take_ownership_at_the_same_moment_are_recorded_one_after_the_other(world):
    made = lib.board(world.people["ann"])
    path = "/v1/dashboards/%s" % made["id"]
    one, two = world.race(
        lambda: world.people["bob"].post(path + "/take-ownership"),
        lambda: world.elsewhere["cy"].post(path + "/take-ownership"))
    assert one.status == 200 and two.status == 200, (one.data(), two.data())
    ann, bob, cy = (world.people[name].user_id for name in ("ann", "bob", "cy"))
    # The first request holds the write lock, so it is first: bob took it from ann, and
    # cy took it from bob. Both events of each say so, the store's and the request's
    # own, whatever order the audit log gives them in.
    changes = [event for event in world.events("dashboard.update")
               if (event.get("detail") or {}).get("reason") == "ownership taken"]
    for taken in (changes, world.events("dashboard.take_ownership")):
        assert len(taken) == 2
        assert {event["actor"]["id"]: event["detail"]["previous_owner_id"]
                for event in taken} == {bob: ann, cy: bob}
    assert world.stored(made)["owner_id"] == cy


def test_a_dashboard_taken_while_its_owner_deletes_it_is_not_deleted_by_who_lost_it(world):
    """Only the owner deletes a dashboard. So either the delete came first and there
    was nothing left to take, or it was taken first and the delete was refused."""
    made = lib.board(world.people["ann"])
    path = "/v1/dashboards/%s" % made["id"]
    deleted, taken = world.race(
        lambda: world.people["ann"].delete(path),
        lambda: world.elsewhere["cy"].post(path + "/take-ownership"))
    assert (deleted.status, taken.status) in ((200, 404), (403, 200)), (
        deleted.data(), taken.data())
    left = world.app.store.find("dashboards", made["id"])
    assert (left is None) == (deleted.status == 200)


def test_a_dashboard_made_private_while_someone_takes_it_is_private_or_taken_not_both(world):
    made = lib.board(world.people["ann"])
    path = "/v1/dashboards/%s" % made["id"]
    taken, hidden = world.race(
        lambda: world.people["cy"].post(path + "/take-ownership"),
        lambda: world.elsewhere["ann"].patch(path, {"visibility": "private"}))
    # Taken first: it is no longer ann's to hide (403), or it moved since she read it
    # (409). Hidden first: there is nothing to take.
    assert (taken.status, hidden.status) in ((200, 403), (200, 409), (404, 200)), (
        taken.data(), hidden.data())
    stored = world.stored(made)
    if taken.status == 200:
        assert stored["owner_id"] == world.people["cy"].user_id
        assert stored["visibility"] == "workspace"
    else:
        assert stored["owner_id"] == world.people["ann"].user_id
        assert stored["visibility"] == "private"


def test_a_change_made_from_a_dashboard_that_moved_since_is_refused_and_loses_nothing(world):
    """Two people change different things and neither names a version. The one who
    read first writes last: its change was made from a copy that is no longer what is
    stored, so it is refused with a 409 and the other's panels are not written over."""
    made = lib.board(world.people["ann"], editors=["team-b"])
    path = "/v1/dashboards/%s" % made["id"]
    panels = [{"title": "Team b events", "chart": "stat", "query": "team=b | count"}]
    renamed, added = world.race(
        lambda: world.people["ann"].patch(path, {"name": "Renamed"}),
        lambda: world.elsewhere["bob"].patch(path, {"panels": panels}))
    assert added.status == 200, added.data()
    assert renamed.status == 409 and lib.error_code(renamed) == "version_conflict"
    stored = world.stored(made)
    assert [panel["title"] for panel in stored["panels"]] == ["Team b events"]
    assert stored["name"] == "Team activity"
    again = world.people["ann"].patch(path, {"name": "Renamed"})
    assert again.status == 200, again.data()
    stored = world.stored(made)
    assert stored["name"] == "Renamed"
    assert [panel["title"] for panel in stored["panels"]] == ["Team b events"]
