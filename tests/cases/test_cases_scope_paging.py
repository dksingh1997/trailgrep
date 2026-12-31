"""`GET /v1/cases` for a caller whose role limits the data: the list is read to its real
end, by a position in the order, and a count that stopped early says so.

docs/site/api/paging.md: "`total`: How many records match in all", "A `next` of null
means that you have read everything" and "you will not see a record twice on the lists
that page by a position in the order (alerts, cases, the audit log)".

For such a caller the route used to read the newest 5,000 cases and answer as if they
were all: `total` was the number read and the last page had `next: null`. Its cursor was
the id of the last case shown, looked for among the cases as they are now: when that
case was gone (deleted, merged away, no longer in the filter) the list began again at
the first case, and a cursor that named no case was answered with the first page.
"""

import pytest

from test_cases_routes import make, new_alert, user

from trailgrep.api.routes import cases as routes
from trailgrep.api.testing import call


def _filled(count, hidden=()):
    """`count` cases, newest last. The ones numbered in `hidden` link an alert that does
    not say which index its events came from, so a caller with a limited scope may not
    see them (`Visibility.case`)."""
    app, router = make()
    app.store.create("roles", {"name": "prod-cases", "permissions": ["cases:read"],
                               "indexes": ["prod"]})
    cases = app.service("cases")
    made = []
    with app.store.transaction():
        for number in range(count):
            body = {"title": "Case %05d" % number, "tags": ["even" if number % 2 == 0 else "odd"]}
            if number in hidden:
                body["alerts"] = [new_alert(app, title="Elsewhere %d" % number).id]
            made.append(cases.create(body).id)
    return app, router, user(app, "pat", ["prod-cases"]), made


def _read_all(app, router, principal=None, query="limit=500", pages=200):
    seen, sizes, cursor, last = [], [], None, None
    for _ in range(pages):
        url = "/v1/cases?" + query + ("&cursor=" + cursor if cursor else "")
        response = call(app, router, "GET", url, principal=principal)
        assert response.status == 200, response.json_body()
        last = response.json_body()
        seen.extend(item["id"] for item in last["items"])
        sizes.append(len(last["items"]))
        cursor = last["next"]
        if not cursor:
            return seen, last, sizes
    raise AssertionError("the list did not end after %d pages" % pages)


def test_a_scoped_caller_reads_every_case_and_is_told_when_the_total_is_not_all(monkeypatch):
    monkeypatch.setattr(routes, "CASE_SCAN", 500)
    count = 503
    app, router, scoped, made = _filled(count)
    # For comparison: an unrestricted caller reads all of them and `total` is their number.
    seen, last, _ = _read_all(app, router)
    assert len(set(seen)) == count and last["total"] == count and "partial" not in last
    # None of these cases holds an alert or a pinned event, so the scoped caller may see
    # every one of them.
    seen, last, _ = _read_all(app, router, principal=scoped)
    assert seen == list(reversed(made)), (
        "the scoped caller read %d of %d cases, total=%r, next=%r"
        % (len(set(seen)), count, last["total"], last["next"]))
    first = call(app, router, "GET", "/v1/cases?limit=2", principal=scoped).json_body()
    for answer in (first, last):
        assert answer["total"] == 500 and answer["partial"] is True
        assert "newest 500" in answer["note"] and "next" in answer["note"]


def test_exactly_the_scan_is_whole_for_a_scoped_caller(monkeypatch):
    """The boundary: exactly as many cases as one call reads are all read, `total` is
    their number, and nothing is said to be cut."""
    monkeypatch.setattr(routes, "CASE_SCAN", 500)
    app, router, scoped, made = _filled(500)
    seen, last, _ = _read_all(app, router, principal=scoped)
    assert seen == list(reversed(made))
    assert last["total"] == 500 and set(last) == {"items", "next", "total"}
    one_more = app.service("cases").create({"title": "One more"})
    seen, last, _ = _read_all(app, router, principal=scoped)
    assert seen == [one_more.id] + list(reversed(made)) and last["partial"] is True


def test_a_scoped_caller_is_not_given_a_case_twice_when_one_is_deleted():
    app, router, scoped, made = _filled(6)
    first = call(app, router, "GET", "/v1/cases?limit=2", principal=scoped).json_body()
    assert len(first["items"]) == 2 and first["next"] and first["total"] == 6
    seen = [item["id"] for item in first["items"]]
    assert call(app, router, "DELETE", "/v1/cases/" + seen[-1]).status == 200
    cursor, pages = first["next"], 0
    while cursor and pages < 20:
        page = call(app, router, "GET", "/v1/cases?limit=2&cursor=" + cursor,
                    principal=scoped).json_body()
        seen.extend(item["id"] for item in page["items"])
        cursor, pages = page["next"], pages + 1
    assert seen == list(reversed(made)), (
        "the pass over 6 cases returned %d items, %d of them different"
        % (len(seen), len(set(seen))))


def test_a_case_that_leaves_the_filter_between_two_pages_moves_no_other():
    """A pass over the open cases that resolves each page before asking for the next."""
    app, router, scoped, made = _filled(7)
    seen, cursor, pages = [], None, 0
    while pages < 20:
        url = "/v1/cases?status=open&limit=2" + ("&cursor=" + cursor if cursor else "")
        page = call(app, router, "GET", url, principal=scoped).json_body()
        for item in page["items"]:
            seen.append(item["id"])
            changed = call(app, router, "PATCH", "/v1/cases/" + item["id"],
                           {"status": "resolved", "resolution": "Done"})
            assert changed.status == 200, changed.json_body()
        cursor, pages = page["next"], pages + 1
        if not cursor:
            break
    assert seen == list(reversed(made))
    left = call(app, router, "GET", "/v1/cases?status=open", principal=scoped).json_body()
    assert left == {"items": [], "next": None, "total": 0}


@pytest.mark.parametrize("cursor", ["garbage", "case_never_existed", "o2", "%20x"])
def test_a_cursor_that_no_list_gave_out_is_refused_for_a_scoped_caller_too(cursor):
    app, router, scoped, made = _filled(6)
    for principal in (None, scoped):
        answer = call(app, router, "GET", "/v1/cases?limit=2&cursor=" + cursor,
                      principal=principal)
        assert answer.status == 400, (
            "the damaged cursor was answered %d with %d cases, as if it were the first "
            "page" % (answer.status, len(answer.json_body().get("items") or [])))
    # The id of a case that exists is no cursor either, and a cursor of other filters is
    # refused as it is for anyone.
    assert call(app, router, "GET", "/v1/cases?limit=2&cursor=" + made[2],
                principal=scoped).status == 400
    following = call(app, router, "GET", "/v1/cases?limit=2", principal=scoped).json_body()["next"]
    assert call(app, router, "GET", "/v1/cases?status=open&limit=2&cursor=" + following,
                principal=scoped).status == 400


def test_a_scoped_caller_pages_past_the_cases_they_may_not_see():
    hidden = {1, 2, 3, 6, 9, 10}
    app, router, scoped, made = _filled(12, hidden=hidden)
    mine = [made[number] for number in reversed(range(12)) if number not in hidden]
    assert call(app, router, "GET", "/v1/cases").json_body()["total"] == 12
    for limit in (1, 2, 3, 5, 6, 7, 500):
        seen, last, sizes = _read_all(app, router, scoped, "limit=%d" % limit)
        assert seen == mine and last["total"] == 6 and "partial" not in last, limit
        assert all(size <= limit for size in sizes)
    # With another filter that the store cannot test either (a tag).
    seen, last, _ = _read_all(app, router, scoped, "tag=even&limit=2")
    assert seen == [made[number] for number in (8, 4, 0)] and last["total"] == 3
    # A caller who may see none of them: an empty list that says it is whole.
    app.store.create("roles", {"name": "other-cases", "permissions": ["cases:read"],
                               "indexes": ["elsewhere"]})
    for number in range(12):
        if number not in hidden:
            app.service("cases").link_alerts(made[number],
                                             [new_alert(app, title="Later %d" % number).id])
    nobody = user(app, "sam", ["other-cases"])
    assert call(app, router, "GET", "/v1/cases?limit=2", principal=nobody).json_body() == {
        "items": [], "next": None, "total": 0}


def test_a_page_that_runs_out_of_its_scan_is_short_and_its_next_goes_on(monkeypatch):
    """One call reads at most `CASE_SCAN` cases for its page. Here that is 4, and the
    four newest cases are hidden: the first page is empty and still has a `next`, and
    following `next` reaches every case the caller may see, once."""
    monkeypatch.setattr(routes, "CASE_SCAN", 4)
    hidden = {11, 10, 9, 8, 5, 4, 3, 2, 1}
    app, router, scoped, made = _filled(12, hidden=hidden)
    first = call(app, router, "GET", "/v1/cases?limit=2", principal=scoped).json_body()
    assert first["items"] == [] and first["next"]
    assert first["total"] == 0 and first["partial"] is True and first["note"]
    seen, last, sizes = _read_all(app, router, scoped, "limit=2")
    assert seen == [made[7], made[6], made[0]]
    assert sizes[0] == 0 and last["next"] is None
    # The unrestricted list of the same cases is not touched by the setting.
    seen, last, _ = _read_all(app, router, None, "limit=5")
    assert seen == list(reversed(made)) and last["total"] == 12 and "partial" not in last


def test_the_scan_is_a_setting_with_a_default_and_a_range(monkeypatch):
    assert routes.CASE_SCAN_VARIABLE == "TRAILGREP_CASES_SCOPE_SCAN"
    monkeypatch.delenv(routes.CASE_SCAN_VARIABLE, raising=False)
    assert routes._case_scan() == routes.DEFAULT_CASE_SCAN == 5000
    for text, expected in (("250", 250), (" 20000 ", 20000), ("99", 100), ("0", 100),
                           ("-5", 100), ("1000001", 1000000), ("many", 5000), ("", 5000),
                           ("1e3", 5000), ("12.5", 5000)):
        monkeypatch.setenv(routes.CASE_SCAN_VARIABLE, text)
        assert routes._case_scan() == expected, text
