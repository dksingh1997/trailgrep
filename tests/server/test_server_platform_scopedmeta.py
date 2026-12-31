"""What `meta` says about a query that the data scope makes the server run in memory.

A query is run in memory (scan, mask, then stages) when the caller's roles restrict the
indexes it reads in different ways, or when the caller has masked fields and the query
holds a free-text term. Its `meta` must mean what the executor's means:

- `more` is true when matching events remain beyond the ones returned;
- a scan that stopped at `max_scan` is `partial`: `exact` false, `more` true and a note;
- the stand-in that pins a query to "no readable index" is never shown.

The corpus is the one of `server_testlib`: six `main` events (three of team a, three of
team b) and two `other` events, all newer than an hour.
"""

import json

import pytest
from server_testlib import PASSWORD, make_app

from trailgrep.auth import Principal
from trailgrep.query import Result
from trailgrep.server import scoped

MASKED_NOTE = "free-text terms were matched against the fields your role can see"
GROUPS_NOTE = "run in memory: your roles restrict the indexes read in different ways"


def person(app, name, *roles):
    user = app.auth.create_user(name, PASSWORD, roles=list(roles))
    return Principal("user", user_id=user.id, username=name)


@pytest.fixture
def people(app):
    """ann: `ma*`, rows of team a, without `user.email`. bo: ann's role and all of
    `other`. cy: a role that reads no index."""
    app.store.create("roles", {"name": "team-a", "permissions": ["query:run"],
                               "indexes": ["ma*"], "restriction_filter": "team=a",
                               "masked_fields": ["user.email"]})
    app.store.create("roles", {"name": "others", "permissions": ["query:run"],
                               "indexes": ["other"]})
    app.store.create("roles", {"name": "nothing", "permissions": ["query:run"]})
    return {"ann": person(app, "ann@example.com", "team-a"),
            "bo": person(app, "bo@example.com", "team-a", "others"),
            "cy": person(app, "cy@example.com", "nothing")}


def messages(result):
    return [event["msg"] for event in result.events]


# -- more ------------------------------------------------------------------------------

def test_a_limit_that_cuts_the_list_says_more_under_a_mask(app, people):
    ann = people["ann"]
    whole = app.query(ann, "hello")
    assert messages(whole) == ["hello 0", "hello 2", "hello 4"]
    assert whole.meta["more"] is False and whole.meta["exact"] is True
    assert whole.meta["partial"] is False and whole.meta["notes"] == [MASKED_NOTE]

    cut = app.query(ann, "hello", limit=1)
    assert messages(cut) == ["hello 0"]
    assert cut.meta["more"] is True                  # two more match and may be seen
    assert cut.meta["partial"] is False
    # A count of the events read is not the count of the events that match.
    assert cut.meta["exact"] is False or cut.meta["matched"] == len(whole.events)
    assert cut.meta["notes"] == [MASKED_NOTE]        # a limit is not a reason for a note

    exactly = app.query(ann, "hello", limit=3)
    assert len(exactly.events) == 3 and exactly.meta["more"] is False   # nothing is left


def test_head_below_the_limit_is_not_more(app, people):
    """`head 2` asked for two events and got them: nothing was cut short. The executor
    says the same for a query it runs itself."""
    for who in ("ann", "bo"):
        found = app.query(people[who], "hello | head 2")
        assert len(found.events) == 2 and found.meta["more"] is False, who
    system = app.query(Principal.system(), "hello | head 2")
    assert len(system.events) == 2 and system.meta["more"] is False
    # `head` above the limit: the limit decides, and it leaves events behind.
    found = app.query(people["ann"], "hello | head 5", limit=2)
    assert len(found.events) == 2 and found.meta["more"] is True


def test_a_limit_says_more_across_indexes_restricted_in_different_ways(app, people):
    bo = people["bo"]
    whole = app.query(bo, "msg:hello")               # no free text: only the two groups
    assert messages(whole) == ["hello other", "hello 0", "hello 2", "hello 4"]
    assert whole.meta["more"] is False and whole.meta["notes"] == [GROUPS_NOTE]
    assert whole.meta["indexes"] == ["main", "other"]

    for limit in (1, 2, 3):
        cut = app.query(bo, "msg:hello", limit=limit)
        assert messages(cut) == messages(whole)[:limit]
        assert cut.meta["more"] is True, limit
        assert cut.meta["partial"] is False
        # A count of the events read is not the count of the events that match.
        assert cut.meta["exact"] is False or cut.meta["matched"] == len(whole.events)
    assert app.query(bo, "msg:hello", limit=4).meta["more"] is False

    # One index holds a single match and the limit is one: the other index decides.
    assert app.query(bo, "msg:other", limit=1).meta["more"] is True      # hello, bye
    assert app.query(bo, 'msg:"hello other"', limit=1).meta["more"] is False


def test_a_limit_of_zero_still_says_whether_anything_matches(app, people):
    found = app.query(people["bo"], "msg:hello", limit=0)
    assert found.events == [] and found.meta["more"] is True
    nothing = app.query(people["bo"], "msg:absent", limit=0)
    assert nothing.events == [] and nothing.meta["more"] is False


def test_events_that_pass_through_a_stage_are_cut_at_the_limit_with_more(app, people):
    found = app.query(people["bo"], "msg:hello | sort msg", limit=2)
    assert messages(found) == ["hello 0", "hello 2"]
    assert found.meta["more"] is True and found.meta["partial"] is False
    whole = app.query(people["bo"], "msg:hello | sort msg", limit=10)
    assert len(whole.events) == 4 and whole.meta["more"] is False


# -- partial ---------------------------------------------------------------------------

def test_a_scan_that_stops_at_its_budget_is_partial_inexact_and_says_so(app, people):
    ann = people["ann"]
    found = app.query(ann, "hello", max_scan=2)
    assert messages(found) == ["hello 0", "hello 2"]
    meta = found.meta
    assert (meta["partial"], meta["exact"], meta["more"]) == (True, False, True)
    assert meta["notes"] == [
        "Read the newest 2 matching events and stopped at the scan limit of 2; the result "
        "covers those only. Narrow the time range or the filter.", MASKED_NOTE]
    assert meta["matched"] == 2 and meta["scanned"] == 2

    # A budget that covers every match is not partial.
    enough = app.query(ann, "hello", max_scan=3)
    assert len(enough.events) == 3
    assert (enough.meta["partial"], enough.meta["exact"], enough.meta["more"]) == (
        False, True, False)


def test_a_table_over_a_scan_that_stopped_is_partial_too(app, people):
    bo = people["bo"]
    whole = app.query(bo, "msg:hello | stats count() by team")
    assert whole.rows == [["a", 4]]
    assert (whole.meta["partial"], whole.meta["exact"], whole.meta["more"]) == (
        False, True, False)

    short = app.query(bo, "msg:hello | stats count() by team", max_scan=2)
    assert short.rows == [["a", 3]]                  # two of main, the one of other
    meta = short.meta
    assert (meta["partial"], meta["exact"], meta["more"]) == (True, False, True)
    notes = [note for note in meta["notes"] if "scan limit" in note]
    assert len(notes) == 1 and "scan limit of 2" in notes[0]
    assert meta["notes"][-1] == GROUPS_NOTE


def test_the_budget_is_per_set_of_indexes_and_the_note_says_so(app, people):
    """Each set of indexes the roles restrict in one way is scanned with the whole
    budget, so more events than the budget can come back. The note must not read as if
    the limit had been ignored."""
    found = app.query(people["bo"], "hello", max_scan=2)
    assert len(found.events) == 3
    assert found.meta["partial"] is True and found.meta["exact"] is False
    assert found.meta["notes"] == [
        "Read 3 matching events and stopped at the scan limit of 2, which is applied to "
        "each set of indexes your roles restrict in one way; the result covers those "
        "only. Narrow the time range or the filter.", GROUPS_NOTE, MASKED_NOTE]


def test_the_executor_and_the_in_memory_path_agree_on_partial(app, people):
    """The same budget on the same data, once run by the executor (the system reads
    everything) and once in memory (bo): both say partial, inexact, more, with a note
    that names the scan limit."""
    for who in (Principal.system(), people["bo"]):
        meta = app.query(who, "msg:hello", max_scan=1, limit=50).meta
        assert (meta["partial"], meta["exact"], meta["more"]) == (True, False, True), who
        assert any("scan limit" in note for note in meta["notes"]), meta["notes"]


# -- what a mask must not give away -----------------------------------------------------

def test_more_under_a_mask_is_decided_by_what_the_caller_may_see(app, people):
    """`example.com` is in the masked `user.email` of every event and nowhere else, so
    the engine finds three events of team a and ann may be shown none. Nothing in the
    answer may differ from a term that matches nothing."""
    ann = people["ann"]
    hidden = app.query(ann, "example.com", limit=1)
    absent = app.query(ann, "nothing-like-this", limit=1)
    for found in (hidden, absent):
        assert found.events == []
        assert found.meta["more"] is False and found.meta["partial"] is False
        assert found.meta["matched"] == 0 and found.meta["scanned"] == 0
        assert found.meta["notes"] == [MASKED_NOTE]
    assert json.dumps(hidden.meta, sort_keys=True) == json.dumps(
        dict(absent.meta, total_ms=hidden.meta["total_ms"],
             engine_queries=hidden.meta["engine_queries"],
             engine_ms=hidden.meta["engine_ms"]), sort_keys=True)


def test_notes_of_a_masked_scan_never_quote_the_engines_count(app, people):
    """The executor's own note for a capped read says how many events the engine found
    ("2 of 3 matching events"). Under a mask that count includes matches inside hidden
    fields, so the note is written from what was kept instead."""
    found = app.query(people["ann"], "hello OR example.com", max_scan=2)
    text = " ".join(found.meta["notes"])
    assert " of 3 " not in text and "engine found" not in text
    assert found.meta["partial"] is True and "scan limit of 2" in text


# -- the stand-in for "no readable index" ------------------------------------------------

def test_no_index_notes_quote_the_callers_words(app, people):
    for who in ("ann", "bo", "cy"):
        found = app.query(people[who], "_index=zz* hello")
        assert found.events == [] and found.meta["indexes"] == []
        assert found.meta["notes"] == ["no index matches _index=zz*; nothing was searched"]
        assert found.meta["more"] is False and found.meta["partial"] is False
    two = app.query(people["bo"], "_index=zz* _index=yy* hello")
    assert two.meta["notes"] == ["no index matches _index=(zz* yy*); nothing was searched"]
    # No `_index` at all and no index to read: nothing of the caller's to quote.
    bare = app.query(people["cy"], "hello | stats count()")
    assert bare.meta["notes"] == [
        "no index that you may read matches the query; nothing was searched"]


QUERIES = ["hello", "_index=zz* hello", "msg:hello", "hello | head 2", "hello | stats count()",
           "_index=zz* | stats count() by team", "msg:hello | sort msg",
           "_index=main msg in (_index=zz* msg:hello | fields msg)"]


@pytest.mark.parametrize("who", ["ann", "bo", "cy"])
def test_the_stand_in_is_never_in_an_answer(app, people, who):
    for text in QUERIES:
        try:
            found = app.query(people[who], text, limit=2, max_scan=3)
        except Exception as err:  # noqa: BLE001 - a refusal is an answer too
            shown = str(err) + json.dumps(getattr(err, "details", None) or {}, default=str)
        else:
            shown = json.dumps(found.to_dict(), default=str)
        assert scoped.NO_INDEX not in shown and "~none" not in shown, (who, text, shown)


def test_an_executor_that_echoes_the_stand_in_is_cleaned_up(tmp_path):
    """The executor is injectable. One that puts the pinned index pattern in a note or
    in the list of indexes must not get it past this layer."""
    calls = []

    def echo(query, engine, start, end, **options):
        calls.append(options)
        result = Result(events=[])
        result.meta["notes"] = ["no index matches _index=%s; nothing was searched"
                                % " ".join(query.indexes), "kept as it is"]
        result.meta["indexes"] = list(query.indexes)
        return result

    app = make_app(tmp_path, execute=echo)
    try:
        app.store.create("roles", {"name": "nothing", "permissions": ["query:run"]})
        cy = person(app, "cy@example.com", "nothing")
        found = app.query(cy, "_index=zz* hello")
        assert calls[-1]["asked_indexes"] == ("zz*",) and calls[-1]["allowed_indexes"] == []
        assert found.meta["notes"] == [scoped.NO_INDEX_NOTE, "kept as it is"]
        assert found.meta["indexes"] == []
        # With an index to read nothing extra is passed and nothing is rewritten.
        app.query(Principal.system(), "hello")
        assert "asked_indexes" not in calls[-1]
        assert calls[-1]["allowed_indexes"] == ["main", "other"]
    finally:
        app.close()
