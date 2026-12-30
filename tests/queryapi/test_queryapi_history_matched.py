"""What the query history says about how many events a run matched.

`meta.matched` of an answer is the number of events that match when the index answered
the filter, or when the run read to the end. A run that stopped at its `limit` or at
the scan limit has in it the events found by then, and says so with `more` and
`exact`. History kept the number and none of the flags, and the console printed it as
"N events" beside the query. The entry now has `matched` only when it is the total;
otherwise `more` is true and the number is `at_least`.
"""

from queryapi_testlib import data, make_events

from trailgrep.queryapi.saved import JOBS, History


def messages(app, count=3000):
    events = make_events(count, step=1, index_tag="msgs")
    for number, event in enumerate(events):
        event["msg"] = "hello world %d" % number
    app.engine.add("msgs", events)


def newest(api, ann):
    return data(api("GET", "/v1/query/history", principal=ann))["items"][0]


def test_a_run_cut_at_its_limit_is_not_remembered_as_that_many_events(app, api, user):
    ann = user("ann", "analyst")
    messages(app)
    query = "_index=msgs msg=*ell*"            # checked row by row; all 3,000 events match
    whole = data(api("POST", "/v1/query", {"query": query, "limit": 5000}, principal=ann))
    assert len(whole["events"]) == 3000 and whole["meta"]["more"] is False
    entry = newest(api, ann)
    assert (entry["matched"], entry["more"], entry["at_least"]) == (3000, False, None)

    cut = data(api("POST", "/v1/query", {"query": query, "limit": 50}, principal=ann))["meta"]
    # The answer itself is honest: more match, and `matched` is the events read so far.
    assert cut["more"] is True and cut["exact"] is False and cut["matched"] == 50
    entry = newest(api, ann)
    assert entry["query"] == query and entry["runs"] == 2
    assert (entry["matched"], entry["more"], entry["at_least"]) == (None, True, 50), (
        "the history entry of the run that was cut: %r; 3,000 events match" % (entry,))


def test_a_run_stopped_by_the_scan_limit_is_not_remembered_as_a_total(app, api, user):
    ann = user("ann", "analyst")
    messages(app)
    query = "_index=msgs msg=*ell* | stats count()"
    meta = data(api("POST", "/v1/query", {"query": query, "max_scan": 100},
                    principal=ann))["meta"]
    assert meta.get("partial") is True and meta["exact"] is False
    entry = newest(api, ann)
    assert entry["matched"] is None and entry["more"] is True
    assert entry["at_least"] == meta["matched"]


def test_a_total_the_index_counted_is_kept_though_the_rows_were_cut(app, api, user):
    """The engine answers this filter itself: `matched` is every matching event."""
    ann = user("ann", "analyst")
    meta = data(api("POST", "/v1/query", {"query": "_index=prod", "limit": 10},
                    principal=ann))["meta"]
    assert meta["more"] is True and meta["exact"] is True and meta["matched"] == 120
    entry = newest(api, ann)
    assert (entry["matched"], entry["more"], entry["at_least"]) == (120, False, None)


def test_what_is_kept_for_each_kind_of_answer():
    from trailgrep.queryapi.saved import counted
    assert counted(None) == {"matched": None, "more": None, "at_least": None}      # an export
    assert counted({}) == {"matched": None, "more": None, "at_least": None}
    assert counted({"matched": 0, "exact": False, "more": False}) == {
        "matched": 0, "more": False, "at_least": None}                  # nothing matched
    assert counted({"matched": 7, "exact": True, "more": True, "partial": True}) == {
        "matched": 7, "more": False, "at_least": None}
    assert counted({"matched": 7, "exact": False, "partial": True}) == {
        "matched": None, "more": True, "at_least": 7}
    assert counted({"matched": 7, "more": True}) == {
        "matched": None, "more": True, "at_least": 7}
    assert counted({"matched": True}) == {"matched": None, "more": None, "at_least": None}


def test_an_entry_written_before_the_flags_were_kept_says_it_does_not_know(app, api, user):
    ann = user("ann", "analyst")
    app.store.create(JOBS, {"record": "history", "owner": ann.user_id, "query": "_index=prod",
                            "start": "-1h", "end": None, "ran_at": app.now(), "runs": 4,
                            "matched": 50, "total_ms": 3, "source": "api", "how": "query"})
    entry = History(app).list(ann)["items"][0]
    assert entry["matched"] == 50 and entry["more"] is None and entry["at_least"] is None
