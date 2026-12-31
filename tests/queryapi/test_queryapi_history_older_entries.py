"""History entries written before a count that stopped at a `head` was kept apart.

Such an entry of `msg=*ell* | head 5` holds `matched: 5` and `more: false` for a filter
that matches 3,000 events. So does the entry of a run that found five and no more: the
run is gone, and the entry does not say which it was. New entries say how they were
counted (`counting`). An entry without it, of a query whose `head` a read can stop at,
is shown with its number as `at_least`: that much is true of both. A number below the
rows of the `head` stays `matched`, because that `head` never had its rows and the run
read to the end. Every other entry is shown as it was kept, and no entry, whatever it
holds, fails the list.
"""

import pytest
from queryapi_testlib import data, make_events

from trailgrep.api.testing import FakeApp
from trailgrep.auth import Principal
from trailgrep.queryapi.saved import COUNTING, JOBS, History

ROW_CHECKED = "_index=msgs msg=*ell*"      # checked row by row
EVENTS = 3000                              # all of them match it
ROWS = 5                                   # what `head 5` took
RUNS = 4                                   # runs an older entry had counted


def older(app, owner, query, matched, **more):
    """An entry as the server wrote it before: the flags, and no `counting`."""
    body = {"record": "history", "owner": owner.user_id, "query": query, "start": None,
            "end": None, "ran_at": app.now(), "runs": RUNS, "matched": matched, "more": False,
            "at_least": None, "total_ms": 3, "source": "api", "how": "query"}
    body.update(more)
    return app.store.create(JOBS, body).id


def count(entry):
    return entry["matched"], entry["more"], entry["at_least"]


def listed(api, ann):
    return data(api("GET", "/v1/query/history?limit=500", principal=ann))["items"]


@pytest.fixture
def ann(user):
    return user("ann", "analyst")


@pytest.mark.parametrize("stages", [
    "| head 5",
    "| limit 5",
    "| eval x = 1 | head 5",
    "| fields msg | head 5",
    "| rename msg as text | head 5",
    "| head 5 | stats count()",
    "| head 5 | head 2",
])
def test_the_rows_of_a_head_in_an_older_entry_are_shown_as_at_least(app, api, ann, stages):
    older(app, ann, "%s %s" % (ROW_CHECKED, stages), ROWS)
    entry, = listed(api, ann)
    assert count(entry) == (None, True, ROWS)
    assert entry["runs"] == RUNS and entry["query"].endswith(stages)   # the rest is as kept
    assert count(History(app).list(ann)["items"][0]) == (None, True, ROWS)


@pytest.mark.parametrize("stages, matched", [
    ("", EVENTS),                              # no `head`: the run read to the end
    ("| sort n | head 5", EVENTS),             # a sort reads every event first
    ("| where n >= 0 | head 5", EVENTS),
    ("| dedup _type | head 5", EVENTS),
    ("| stats count() by _type | head 5", EVENTS),
    ("| join type=inner {{ _index=msgs | fields n }} on n | head 5", EVENTS),
    ("| tail 5", EVENTS),
])
def test_an_older_entry_of_a_query_that_read_to_the_end_keeps_its_total(
        app, api, ann, stages, matched):
    older(app, ann, "%s %s" % (ROW_CHECKED, stages), matched)
    assert count(listed(api, ann)[0]) == (matched, False, None)


@pytest.mark.parametrize("found", [0, 1, ROWS - 1])
def test_a_number_below_the_rows_of_the_head_is_a_total(app, api, ann, found):
    """`head 5` that got three events never had its rows: the run read to the end."""
    older(app, ann, "_index=msgs msg=*rare* | head %d" % ROWS, found)
    assert count(listed(api, ann)[0]) == (found, False, None)


def test_a_number_above_the_rows_of_the_head_is_not_trusted_either(app, api, ann):
    """The index had counted this filter: 120 was the total. An entry of a query that
    was run in memory under a data scope holds the events read by the time `head` had
    its rows, which is above them too. The two cannot be told apart."""
    older(app, ann, "_index=prod | head %d" % ROWS, 120)
    assert count(listed(api, ann)[0]) == (None, True, 120)


def test_an_entry_from_before_the_flags_were_kept(app, api, ann):
    """Older still: `matched` and neither `more` nor `at_least`."""
    def bare(query, matched):
        app.store.create(JOBS, {
            "record": "history", "owner": ann.user_id, "query": query, "start": "-1h",
            "end": None, "ran_at": app.now(), "runs": RUNS, "matched": matched, "total_ms": 3,
            "source": "api", "how": "query"})
    bare("_index=prod", 50)
    bare("%s | head %d" % (ROW_CHECKED, ROWS), ROWS)
    head, plain = listed(api, ann)
    assert count(head) == (None, True, ROWS)
    assert count(plain) == (50, None, None)        # not known, as before


def test_older_entries_that_hold_no_number_are_shown_as_kept(app, api, ann):
    query = "%s | head 500" % ROW_CHECKED
    older(app, ann, query, None, more=True, at_least=50)             # cut at its limit
    older(app, ann, query, None, more=None, at_least=None, how="export")
    older(app, ann, query, None, more=None, at_least=None, how="job")
    job, export, cut = listed(api, ann)
    assert count(cut) == (None, True, 50)
    assert count(export) == (None, None, None) and export["how"] == "export"
    assert count(job) == (None, None, None) and job["how"] == "job"


@pytest.mark.parametrize("query", [
    "_index=msgs msg=*ell* | head",          # no number: does not parse
    "_index=msgs | head five",
    "| | |",
    "((((",
    "",
    None,
    7,
    ["_index=msgs | head 5"],
    {"query": "_index=msgs | head 5"},
    "(" * 5000 + "a" + ")" * 5000,           # deeper than the parser goes
])
def test_an_older_entry_whose_query_cannot_be_read_does_not_fail_the_list(app, api, ann, query):
    older(app, ann, query, ROWS)
    older(app, ann, "%s | head %d" % (ROW_CHECKED, ROWS), ROWS)
    head, odd = listed(api, ann)
    assert count(head) == (None, True, ROWS)
    assert count(odd) == (ROWS, False, None) and odd["query"] == query


@pytest.mark.parametrize("matched", [True, False, "5", [5], {"n": 5}])
def test_an_older_entry_whose_number_is_no_number_is_shown_as_kept(app, api, ann, matched):
    older(app, ann, "%s | head %d" % (ROW_CHECKED, ROWS), matched)
    assert count(listed(api, ann)[0]) == (matched, False, None)


def test_a_fraction_in_an_older_entry_is_a_number(app, api, ann):
    older(app, ann, "%s | head %d" % (ROW_CHECKED, ROWS), float(ROWS))
    assert count(listed(api, ann)[0]) == (None, True, float(ROWS))


def test_running_the_query_again_writes_the_entry_anew(app, api, ann):
    """The filter of this query is counted by the index: 120 is the total, the older
    entry cannot say so, and the run that follows does."""
    query = "_index=prod | head %d" % ROWS
    record = older(app, ann, query, 120)
    assert count(listed(api, ann)[0]) == (None, True, 120)

    answer = data(api("POST", "/v1/query", {"query": query}, principal=ann))
    assert len(answer["events"]) == ROWS and answer["meta"]["matched"] == 120
    entry, = listed(api, ann)
    assert entry["id"] == record and entry["runs"] == RUNS + 1
    assert count(entry) == (120, False, None)
    assert app.store.get(JOBS, record).body["counting"] == COUNTING


def test_an_entry_written_now_says_how_it_was_counted(app, api, ann):
    events = make_events(EVENTS, step=1, index_tag="msgs")
    for number, event in enumerate(events):
        event["msg"] = "hello world %d" % number
    app.engine.add("msgs", events)
    for query, shown in (
            ("_index=prod | head %d" % ROWS, (120, False, None)),
            ("%s | head %d" % (ROW_CHECKED, ROWS), (None, True, ROWS))):
        api("POST", "/v1/query", {"query": query}, principal=ann)
        entry = listed(api, ann)[0]
        assert count(entry) == shown, query
        assert app.store.get(JOBS, entry["id"]).body["counting"] == COUNTING
        assert "counting" not in entry                 # how it is kept, not what is shown


def test_older_entries_are_read_after_a_restart_and_by_a_second_server(tmp_path):
    """The entries are on disk: one server wrote them before the upgrade, and the ones
    that read them are the server after it and another one beside it."""
    before = FakeApp(tmp_path)
    user = before.auth.create_user("ann@example.com", roles=["analyst"])
    ann = Principal("user", user_id=user.id, username="ann@example.com")
    older(before, ann, "%s | head %d" % (ROW_CHECKED, ROWS), ROWS)
    older(before, ann, "%s | head 100" % ROW_CHECKED, 3)
    older(before, ann, ROW_CHECKED, EVENTS)
    before.store.close()

    after, beside = FakeApp(tmp_path), FakeApp(tmp_path)
    try:
        for app in (after, beside):
            plain, few, head = History(app).list(ann)["items"]
            assert count(head) == (None, True, ROWS)
            assert count(few) == (3, False, None)
            assert count(plain) == (EVENTS, False, None)
        # Reading changed nothing that is kept: a server that is still the older one,
        # beside this one, reads its entries as it wrote them.
        kept = [item.body for item in after.store.list(JOBS, {"record": "history"}).items]
        assert [body["matched"] for body in kept] == [ROWS, 3, EVENTS]
        assert all("counting" not in body for body in kept)
    finally:
        beside.store.close()
        after.store.close()
