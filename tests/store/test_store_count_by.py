"""Two things the database does over every record so that no caller has to read a page
of rows and add up: `count_by`, a count per value of a field, and the filter operator
`contains`, which finds a value in a list kept in the body."""

import pytest

from trailgrep.store import Store, ValidationError


def _alerts(store):
    rows = [("r1", "open", None, ["a", "b"], "2026-12-20T10:00:00.000Z"),
            ("r1", "closed", "false_positive", ["a"], "2026-12-20T10:05:00.000Z"),
            ("r1", "closed", "true_positive", [], "2026-12-20T10:01:00.000Z"),
            ("r2", "open", "false_positive", ["b", "a b", "B"], "2026-12-20T09:00:00.000Z"),
            ("r3", "open", None, None, "2026-12-20T08:00:00.000Z")]
    for number, (rule_id, status, resolution, tags, time) in enumerate(rows):
        body = {"rule_id": rule_id, "status": status, "resolution": resolution, "time": time,
                "count": number}
        if tags is not None:
            body["tags"] = tags
        store.create("alerts", body)


def test_contains_finds_a_whole_value_of_a_list_in_the_body(store):
    _alerts(store)

    def numbers(filters):
        return [item.body["count"] for item in store.list("alerts", filters)]

    assert numbers({"tags": {"contains": "a"}}) == [0, 1]
    assert numbers({"tags": {"contains": "b"}}) == [0, 3]
    assert numbers({"tags": {"contains": "B"}}) == [3]
    assert numbers({"tags": {"contains": "a b"}}) == [3]
    for absent in ("", "c", "a,b", "%", "a'--", '"a"'):
        assert numbers({"tags": {"contains": absent}}) == [], absent
    assert numbers({"tags": {"contains": "a"}, "status": "closed"}) == [1]
    assert store.count("alerts", {"tags": {"contains": "b"}}) == 2
    # A field that is not there, or is not a list, holds nothing.
    assert numbers({"labels": {"contains": "a"}}) == []
    assert numbers({"status": {"contains": "open"}}) == [0, 3, 4]      # one value: itself
    for bad in ({"id": {"contains": "x"}}, {"created_at": {"contains": "2026"}},
                {"tags": {"contains": ["a"]}}, {"bad path!": {"contains": "a"}}):
        with pytest.raises(ValidationError):
            store.list("alerts", bad)


def test_a_page_with_contains_is_stable_and_its_cursor_is_tied_to_the_filter(store):
    for number in range(7):
        store.create("alerts", {"rule_id": "r", "status": "open", "count": number,
                                "tags": ["keep"] if number != 3 else ["other"]})
    seen, cursor = [], None
    while True:
        page = store.list("alerts", {"tags": {"contains": "keep"}}, limit=2, cursor=cursor,
                          order="desc")
        for item in page.items:
            seen.append(item.body["count"])
            store.patch("alerts", item.id, {"tags": ["done"]})     # it leaves the filter
        cursor = page.next_cursor
        if cursor is None:
            break
    assert seen == [6, 5, 4, 2, 1, 0]
    cursor = store.list("alerts", {"tags": {"contains": "done"}}, limit=2).next_cursor
    with pytest.raises(ValidationError):
        store.list("alerts", {"tags": {"contains": "other"}}, limit=2, cursor=cursor)


def test_count_by_counts_every_record_per_value(store):
    _alerts(store)
    assert store.count_by("alerts", "rule_id") == {
        "r1": {"count": 3, "latest": None}, "r2": {"count": 1, "latest": None},
        "r3": {"count": 1, "latest": None}}
    # Records without the field are counted under None.
    assert store.count_by("alerts", "assignee") == {None: {"count": 5, "latest": None}}
    assert store.count_by("alerts", "resolution", latest="count") == {
        None: {"count": 2, "latest": 4}, "false_positive": {"count": 2, "latest": 3},
        "true_positive": {"count": 1, "latest": 2}}
    found = store.count_by(
        "alerts", "rule_id", {"time": {"gte": "2026-12-20T09:00:00.000Z"}}, latest="time",
        tallies={"judged": {"resolution": {"exists": True}},
                 "wrong": {"resolution": "false_positive"},
                 "closed_wrong": {"status": "closed", "resolution": "false_positive"},
                 "all": {}})
    assert found == {
        "r1": {"count": 3, "latest": "2026-12-20T10:05:00.000Z", "judged": 2, "wrong": 1,
               "closed_wrong": 1, "all": 3},
        "r2": {"count": 1, "latest": "2026-12-20T09:00:00.000Z", "judged": 1, "wrong": 1,
               "closed_wrong": 0, "all": 1}}
    assert store.count_by("alerts", "status", {"tags": {"contains": "a"}}) == {
        "open": {"count": 1, "latest": None}, "closed": {"count": 1, "latest": None}}
    assert store.count_by("alerts", "rule_id", {"status": "merged"}) == {}
    assert store.count_by("cases", "status") == {}
    assert sum(row["count"] for row in store.count_by("alerts", "created_by").values()) == 5


def test_count_by_is_not_a_page_of_rows(store):
    """More records than any page holds (`MAX_LIMIT` is 1,000)."""
    with store.transaction():
        for number in range(2300):
            store.create("alerts", {"rule_id": "loud" if number % 23 else "quiet",
                                    "status": "open", "time": "2026-12-20T10:%02d:00.000Z"
                                    % (number % 60)})
    found = store.count_by("alerts", "rule_id", latest="time")
    assert found["quiet"]["count"] == 100 and found["loud"]["count"] == 2200
    assert found["loud"]["latest"] == "2026-12-20T10:59:00.000Z"


def test_count_by_refuses_what_a_filter_refuses(store):
    store.create("users", {"username": "a", "active": True})
    for call in (lambda: store.count_by("alerts", "bad path!"),
                 lambda: store.count_by("alerts", "rule_id", latest="x'); DROP TABLE alerts; --"),
                 lambda: store.count_by("alerts", "rule_id", {"status": {"like": "o%"}}),
                 lambda: store.count_by("alerts", "rule_id", tallies={"n": {"bad path!": 1}}),
                 lambda: store.count_by("users", "password_hash"),
                 lambda: store.count_by("users", "active", latest="password_hash"),
                 lambda: store.count_by("users", "active", {"password_hash": "x"})):
        with pytest.raises(ValidationError):
            call()
    assert store.count_by("users", "password_hash", private=True) == {
        None: {"count": 1, "latest": None}}


def test_another_connection_sees_the_counts_and_the_tag_of_what_was_committed(db_path, env, clock):
    """Two stores on one file stand for two processes on one data directory."""
    first = Store(db_path, env=env, clock=clock)
    second = Store(db_path, env=env, clock=clock)
    try:
        first.create("alerts", {"rule_id": "r1", "status": "open", "tags": ["a"]})
        assert second.count_by("alerts", "rule_id") == {"r1": {"count": 1, "latest": None}}
        with first.transaction():
            first.create("alerts", {"rule_id": "r1", "status": "open", "tags": ["a"]})
            # Not committed yet: the other connection still counts one.
            assert second.count("alerts", {"tags": {"contains": "a"}}) == 1
        assert second.count("alerts", {"tags": {"contains": "a"}}) == 2
        assert second.count_by("alerts", "rule_id")["r1"]["count"] == 2
    finally:
        first.close()
        second.close()
