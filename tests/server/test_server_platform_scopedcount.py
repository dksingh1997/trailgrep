"""`matched` of a query that the data scope makes the server run in memory, behind `head`.

A `head` that has its rows stops the scans. The events read by then are not the events
that match, and with `more` false nothing else in the answer says so. `meta.matched` is
then None and `meta.at_least` holds the number, the same as for a query the executor
runs itself (`tests/query/test_query_matched_behind_head.py`). A number in `matched`
without `more` is the number of events that match, for every caller.

The corpus: 600 `main` events (every second one of team a) and 200 `other` events, all
with "hello" in `msg` and all newer than an hour.
"""

import pytest
from server_testlib import PASSWORD, audit_events, make_app, stamp

from trailgrep.auth import Principal
from trailgrep.engine.fake import FakeEngine

MAIN = 600                 # events in `main`
TEAM_A = MAIN // 2         # the ones a member of team a may read
OTHER = 200                # events in `other`, all readable by whoever reads `other`
HEAD = 2                   # rows the `head` asks for
WIDE = 1000                # a limit above every count here


def person(app, name, *roles):
    user = app.auth.create_user(name, PASSWORD, roles=list(roles))
    return Principal("user", user_id=user.id, username=name)


@pytest.fixture
def app(tmp_path):
    engine = FakeEngine()
    engine.add("main", [
        {"_time": stamp(10 + number), "msg": "hello %d" % number, "number": number,
         "team": "a" if number % 2 == 0 else "b",
         "user": {"email": "u%d@example.com" % number}} for number in range(MAIN)])
    engine.add("other", [
        {"_time": stamp(5 + number), "msg": "hello other %d" % number, "number": number,
         "team": "a"} for number in range(OTHER)])
    made = make_app(tmp_path, engine=engine)
    yield made
    made.close()


@pytest.fixture
def people(app):
    """ann: `ma*`, rows of team a, without `user.email` (a free-text term makes her
    query run in memory). bo: ann's role and all of `other` (two groups of indexes:
    always in memory)."""
    app.store.create("roles", {"name": "team-a", "permissions": ["query:run"],
                               "indexes": ["ma*"], "restriction_filter": "team=a",
                               "masked_fields": ["user.email"]})
    app.store.create("roles", {"name": "others", "permissions": ["query:run"],
                               "indexes": ["other"]})
    return {"ann": person(app, "ann@example.com", "team-a"),
            "bo": person(app, "bo@example.com", "team-a", "others")}


def count(result):
    meta = result.meta
    return meta["matched"], meta.get("at_least"), meta["more"], meta["exact"]


def no_total(result, all_of_them):
    """The answer has no count, and says how many events it had found."""
    matched, least, more, exact = count(result)
    assert (matched, more, exact) == (None, False, False), result.meta
    assert not isinstance(least, bool) and isinstance(least, int), result.meta
    assert HEAD <= least < all_of_them, result.meta
    assert result.meta["partial"] is False


# -- a head stopped the scans ------------------------------------------------------------

@pytest.mark.parametrize("who,text,all_of_them", [
    ("ann", "hello | head %d" % HEAD, TEAM_A),                    # a mask and free text
    ("bo", "hello | head %d" % HEAD, TEAM_A + OTHER),             # both reasons
    ("bo", "msg:hello | head %d" % HEAD, TEAM_A + OTHER),         # two groups of indexes
])
def test_a_head_that_stopped_the_scans_gives_no_total(app, people, who, text, all_of_them):
    found = app.query(people[who], text)
    assert len(found.events) == HEAD
    no_total(found, all_of_them)


@pytest.mark.parametrize("who,all_of_them", [("ann", TEAM_A), ("bo", TEAM_A + OTHER)])
def test_a_head_of_exactly_the_limit_is_a_head(app, people, who, all_of_them):
    """`head 2` under a limit of 2 asked for two events and got them. The executor
    says `more: false` for it, and so no number may stand as the total here either."""
    found = app.query(people[who], "hello | head %d" % HEAD, limit=HEAD)
    assert len(found.events) == HEAD
    no_total(found, all_of_them)
    system = app.query(Principal.system(), "hello | head %d" % HEAD, limit=HEAD)
    assert len(system.events) == HEAD and system.meta["more"] is False


def test_the_audit_event_of_such_a_run_holds_no_total(app, people):
    found = app.query(people["ann"], "hello | head %d" % HEAD)
    detail = [event["detail"] for event in audit_events(app)
              if event["action"] == "query.run"][-1]
    assert detail["matched"] is None
    assert detail["at_least"] == found.meta["at_least"]
    assert detail["rows"] == HEAD

    app.query(people["ann"], "hello", limit=WIDE)
    counted = [event["detail"] for event in audit_events(app)
               if event["action"] == "query.run"][-1]
    assert counted["matched"] == TEAM_A and "at_least" not in counted


# -- controls: the number is the total, or `more` says it is not -------------------------

@pytest.mark.parametrize("who,all_of_them", [("ann", TEAM_A), ("bo", TEAM_A + OTHER)])
def test_a_head_that_read_everything_gives_the_total(app, people, who, all_of_them):
    for rows in (all_of_them, all_of_them + 1, WIDE):
        found = app.query(people[who], "hello | head %d" % rows, limit=WIDE)
        assert len(found.events) == all_of_them
        assert count(found) == (all_of_them, None, False, True), rows
        assert "at_least" not in found.meta


@pytest.mark.parametrize("who,all_of_them", [("ann", TEAM_A), ("bo", TEAM_A + OTHER)])
def test_a_limit_that_cuts_the_list_keeps_its_number_and_says_more(app, people, who,
                                                                   all_of_them):
    for text in ("hello", "hello | head %d" % (HEAD + 3)):
        found = app.query(people[who], text, limit=HEAD)
        matched, least, more, exact = count(found)
        assert len(found.events) == HEAD and more is True and exact is False, text
        assert HEAD <= matched < all_of_them and "at_least" not in found.meta, text


@pytest.mark.parametrize("who,all_of_them", [("ann", TEAM_A), ("bo", TEAM_A + OTHER)])
@pytest.mark.parametrize("stages", [
    "| stats count() as events",
    "| sort number | head %d" % HEAD,                 # a sort has to read everything
    "| head %d | stats count() as events" % HEAD,     # stages run over all that was read
])
def test_a_scan_that_read_everything_gives_the_total(app, people, who, all_of_them, stages):
    found = app.query(people[who], "hello " + stages)
    assert count(found) == (all_of_them, None, False, True)
    assert "at_least" not in found.meta


def test_the_executor_s_answer_passes_through_for_a_scoped_caller(app, people):
    """No free text and one group of indexes: the executor runs ann's query under her
    filter. Its engine knows the total behind a `head`, and it is ann's total."""
    found = app.query(people["ann"], "msg:hello | head %d" % HEAD)
    assert len(found.events) == HEAD
    assert count(found) == (TEAM_A, None, False, True)
    system = app.query(Principal.system(), "hello | head %d" % HEAD)
    assert count(system) == (MAIN + OTHER, None, False, True)
