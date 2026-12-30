"""Two requests on one saved query at the same moment, through the whole server.

A change of a saved query looks at the stored query (may this caller change it, who
owns it, how is it shared) and then writes the whole query. Both happen under the
store's write lock, so what is written is decided on the query as it is stored at that
moment and not on a copy that another request has changed since.

Every test stops the first request when it has read the saved query and not yet
written it, starts the second, and lets the first go on when the second has finished
or has found the write lock taken (`dashboards_racelib`). Each test runs twice: with
two requests in one server process, and with two server processes on one data
directory.
"""

import dashboards_racelib as racelib
import dashboards_sharelib as lib
import pytest

QUERY = {"name": "Team a logins", "query": "team=a | count", "start": "-24h", "end": "now"}


@pytest.fixture(params=[1, 2], ids=["two requests in one process",
                                    "two processes on one data directory"])
def world(request, tmp_path):
    made = racelib.World(tmp_path, request.param, "saved_queries")
    yield made
    made.close()


def save(client, **more):
    response = client.post("/v1/saved-queries", dict(QUERY, **more))
    assert response.status == 201, response.data()
    return response.json_body()


@pytest.mark.parametrize("who, more", [("bob", {"editors": ["team-b"]}), ("admin", {})],
                         ids=["an editor", "an administrator"])
def test_a_query_made_private_while_someone_else_saves_it_stays_private(world, who, more):
    saved = save(world.people["ann"], visibility="workspace", **more)
    path = "/v1/saved-queries/%s" % saved["id"]
    edited, hidden = world.race(
        lambda: world.people[who].put(path, dict(QUERY, query="team=b | count")),
        lambda: world.elsewhere["ann"].put(path, dict(QUERY, visibility="private",
                                                      editors=[])))
    assert edited.status == 200, edited.data()
    assert hidden.status == 200, hidden.data()
    stored = world.stored(saved)
    assert stored["visibility"] == "private" and stored["sharing"] == "private"
    assert stored["editors"] == []
    for name in ("bob", "cy", "admin"):
        assert world.people[name].get(path).status == 404, name
    assert world.people["ann"].get(path).json_body()["visibility"] == "private"


def test_ownership_taken_while_the_owner_saves_the_query_stays_taken(world):
    saved = save(world.people["ann"], visibility="workspace")
    path = "/v1/saved-queries/%s" % saved["id"]
    renamed, taken = world.race(
        lambda: world.people["ann"].put(path, dict(QUERY, name="Renamed")),
        lambda: world.elsewhere["cy"].post(path + "/take-ownership"))
    assert renamed.status == 200, renamed.data()
    assert taken.status == 200, taken.data()
    stored = world.stored(saved)
    assert stored["owner"] == world.people["cy"].user_id
    assert stored["owner_name"] == world.people["cy"].username
    assert stored["name"] == "Renamed"
    assert world.people["ann"].put(path, dict(QUERY, name="Ann's")).status == 403


def test_two_who_take_ownership_at_the_same_moment_are_recorded_one_after_the_other(world):
    saved = save(world.people["ann"], visibility="workspace")
    path = "/v1/saved-queries/%s" % saved["id"]
    one, two = world.race(
        lambda: world.people["bob"].post(path + "/take-ownership"),
        lambda: world.elsewhere["cy"].post(path + "/take-ownership"))
    assert one.status == 200 and two.status == 200, (one.data(), two.data())
    taken = [event for event in world.events("saved_query.update")
             if (event.get("detail") or {}).get("reason") == "ownership taken"]
    assert len(taken) == 2
    # The first request holds the write lock, so it is first: bob took it from ann, and
    # cy took it from bob, whatever order the audit log gives the two events in.
    ann, bob, cy = (world.people[name].user_id for name in ("ann", "bob", "cy"))
    assert {event["actor"]["id"]: event["detail"]["previous_owner_id"]
            for event in taken} == {bob: ann, cy: bob}
    assert world.stored(saved)["owner"] == cy


def test_a_query_made_private_while_an_administrator_deletes_it_is_not_both(world):
    """An administrator may delete a query that is shared with everyone and may not
    even see a private one. So either the delete came first and the owner's change
    found nothing, or the owner's change came first and the delete found nothing."""
    saved = save(world.people["ann"], visibility="workspace")
    path = "/v1/saved-queries/%s" % saved["id"]
    deleted, hidden = world.race(
        lambda: world.people["admin"].delete(path),
        lambda: world.elsewhere["ann"].put(path, dict(QUERY, visibility="private")))
    assert (deleted.status, hidden.status) in ((200, 404), (404, 200)), (
        deleted.data(), hidden.data())
    left = world.app.store.find("saved_queries", saved["id"])
    assert (left is None) == (deleted.status == 200)


def test_an_update_that_names_the_version_it_read_is_refused_after_another_change(world):
    saved = save(world.people["ann"], visibility="workspace", editors=["team-b"])
    path = "/v1/saved-queries/%s" % saved["id"]
    first, late = world.race(
        lambda: world.people["ann"].put(path, dict(QUERY, name="Ann's",
                                                   version=saved["version"])),
        lambda: world.elsewhere["bob"].put(path, dict(QUERY, name="Bob's",
                                                      version=saved["version"])))
    assert sorted((first.status, late.status)) == [200, 409], (first.data(), late.data())
    refused = first if first.status == 409 else late
    assert lib.error_code(refused) == "version_conflict"
    assert world.stored(saved)["name"] == ("Bob's" if first.status == 409 else "Ann's")
