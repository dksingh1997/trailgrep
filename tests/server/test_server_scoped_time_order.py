"""Newest first inside one second, for a query that the data scope runs in memory.

A caller whose roles mask a field, or restrict the indexes read in different ways,
has the query run in memory: each group of indexes is scanned, masked, and the events
are put together newest first. "Newest" is by the instant an event happened at. An
event that carries a whole second (`...:05Z`) is the oldest of that second, and one
written with another offset is compared by its instant too: the text of `_time` says
neither.
"""

import time

import pytest
from server_testlib import NOW, PASSWORD

from trailgrep.auth import Principal
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle import guard
from trailgrep.query.stages import newest_first_key
from trailgrep.server import scoped

BASE = NOW - 300


def at(fraction):
    """A `_time` inside the second five minutes before now: "" is the whole second."""
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(BASE)) + fraction + "Z"


def offset(seconds, hours):
    """The instant `seconds` after that second, written with an offset of `hours`."""
    local = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(BASE + seconds + 3600 * hours))
    return "%s%+03d:00" % (local, hours)


def person(app, name, *roles):
    user = app.auth.create_user(name, PASSWORD, roles=list(roles))
    return Principal("user", user_id=user.id, username=name)


@pytest.fixture
def people(app):
    """ann: `main`, rows of team a, without `user.email`. bo: ann's role and all of
    `other`, so two groups of indexes that are restricted in different ways."""
    app.store.create("roles", {"name": "team-a", "permissions": ["query:run"],
                               "indexes": ["ma*"], "restriction_filter": "team=a",
                               "masked_fields": ["user.email"]})
    app.store.create("roles", {"name": "others", "permissions": ["query:run"],
                               "indexes": ["other"]})
    return {"ann": person(app, "ann@example.com", "team-a"),
            "bo": person(app, "bo@example.com", "team-a", "others")}


def marks(result):
    return [event["msg"] for event in result.events]


def add(app, index, rows):
    app.engine.add(index, [{"_time": moment, "msg": "mark " + name, "team": "a"}
                           for name, moment in rows])


def test_the_event_of_the_whole_second_is_the_oldest_of_its_second(app, people):
    add(app, "main", [("whole", at("")), ("late", at(".900")), ("early", at(".100"))])
    found = app.query(people["ann"], "mark")
    assert marks(found) == ["mark late", "mark early", "mark whole"]
    newest = app.query(people["ann"], "mark", limit=1)
    assert marks(newest) == ["mark late"]
    assert newest.meta["more"] is True


def test_newest_first_across_two_groups_of_indexes(app, people):
    add(app, "main", [("whole", at("")), ("half", at(".5"))])
    add(app, "other", [("late", at(".900")), ("early", at(".100"))])
    found = app.query(people["bo"], "mark")
    assert marks(found) == ["mark late", "mark half", "mark early", "mark whole"]
    assert marks(app.query(people["bo"], "mark", limit=1)) == ["mark late"]


def test_an_offset_is_compared_by_its_instant(app, people):
    """`+05:30` reads later than `Z` as text and is the same instant or an earlier one."""
    add(app, "main", [("utc", at("")), ("plus two", offset(2, 5)), ("minus one", offset(1, -8))])
    add(app, "other", [("plus three", offset(3, 1))])
    for who in ("ann", "bo"):
        found = marks(app.query(people[who], "mark"))
        wanted = ["mark plus two", "mark minus one", "mark utc"]
        if who == "bo":
            wanted.insert(0, "mark plus three")
        assert found == wanted, who


def test_the_caller_without_a_mask_and_the_caller_with_one_agree(app, people):
    add(app, "main", [("whole", at("")), ("late", at(".900")), ("early", at(".100"))])
    plain = marks(app.query(Principal.system(), "mark"))
    assert plain == ["mark late", "mark early", "mark whole"]
    assert marks(app.query(people["ann"], "mark")) == plain


def test_an_event_without_a_time_comes_last_and_keeps_its_place():
    """What the key gives for a `_time` that is missing or is no time: older than every
    real one, and equal among themselves so that the read's own order stays."""
    key = newest_first_key
    real = key({"_time": "2026-12-24T09:55:00Z"})
    assert real == (1, "2026-12-24T09:55:00000")                           # to the millisecond
    assert key({}) == key({"_time": None}) == key({"_time": "soon"}) == key("x") < real
    assert key({"_time": "2026-12-24T09:55:00Z"}) < key({"_time": "2026-12-24T09:55:00.001Z"})
    assert key({"_time": "2026-12-24T09:55:00.9Z"}) < key({"_time": "2026-12-24T09:55:01Z"})
    assert key({"_time": "2026-12-24T15:25:00+05:30"}) == real
    # Two events of one millisecond are equal: the stable sort keeps the read's order.
    assert key({"_time": "2026-12-24T09:55:00.0001Z"}) == key({"_time": "2026-12-24T09:55:00.0009Z"})


def test_a_single_read_is_left_as_the_engine_ordered_it(app, people):
    """One group of indexes: the merge must not move anything the engine put in order,
    also not two events of one millisecond."""
    add(app, "main", [("first in", at(".5001")), ("second in", at(".5009")),
                      ("whole", at("")), ("late", at(".900"))])
    engine_order = marks(app.query(Principal.system(), "mark"))
    assert engine_order[0] == "mark late" and engine_order[-1] == "mark whole"
    assert marks(app.query(people["ann"], "mark")) == engine_order


# -- indexes read apart while events are being deleted from one of them ----------------

@pytest.fixture
def apart(tmp_path):
    """`main` has a deletion pending whose filter also matches live events in `other`,
    so every caller, an administrator too, has the two indexes read apart."""
    import test_server_platform_pendingdeletions as pending

    engine = FakeEngine()
    for name in ("main", "other"):
        engine.create_index(name)
    second = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(pending.NOW - 300))
    row = {"_type": "aws:cloudtrail", "eventName": "CreateAccessKey"}
    engine.add("main", [dict(row, _time=second + "Z", _id="whole",
                             userIdentity={"userName": "bob"}),
                        dict(row, _time=second + ".5Z", _id="half",
                             userIdentity={"userName": "bob"}),
                        dict(row, _time=second + ".7Z", _id="gone",
                             userIdentity={"userName": "alice"})])
    engine.add("other", [dict(row, _time=second + ".9Z", _id="late",
                              userIdentity={"userName": "alice"}),
                         dict(row, _time=second + ".1Z", _id="early",
                              userIdentity={"userName": "carol"})])
    made = pending.build(tmp_path / "data", engine)
    record = made.auth.create_user("root", roles=["admin"])
    root = Principal("user", user_id=record.id, username="root")
    pending.delete(made, root)
    yield made, root
    made.close()


def test_indexes_read_apart_come_back_newest_first(apart):
    app, root = apart
    found = app.query(root, "*", None, None, limit=1000)
    assert scoped.APART_NOTE in found.meta["notes"]
    assert [event["_id"] for event in found.events] == ["late", "half", "early", "whole"]
    newest = app.query(root, "*", None, None, limit=1)
    assert [event["_id"] for event in newest.events] == ["late"]


def test_the_lifecycle_guard_puts_its_groups_together_newest_first(apart, monkeypatch):
    """An app that does not hide pending deletions itself is wrapped by the guard, which
    reads the groups apart and puts them together: the same order."""
    app, root = apart
    monkeypatch.setattr(app, guard.WIRED, False, raising=False)
    found = guard.wrap(app).query(root, "*", None, None, limit=1000)
    assert [event["_id"] for event in found.events] == ["late", "half", "early", "whole"]
