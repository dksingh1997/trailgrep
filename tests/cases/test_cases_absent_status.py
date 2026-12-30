"""A case that was stored without a status is an open case, also for the filter.

docs/site/triage/cases.md: a case is `open`, `in_progress` or `resolved`.

The store does not require the status of a case, so a case written by another program
(or by hand, into the database of a test) can be without one. Everything that shows such
a case calls it open: its row in the list, its page, the case figures, the entity page.
The filter `status=open` of `GET /v1/cases` asked the database for the value and so left
it out, and `total` did not count it: the same answer showed the case as open in the
whole list and not at all among the open ones.
"""

from test_cases_routes import make, new_case, user

from trailgrep.api.testing import call


def _stored(app, title, **body):
    """A case as another writer left it: with what the store requires and no more."""
    return app.store.create("cases", dict(body, title=title))


def _three(app, router):
    made = new_case(app, router, title="made by the API")
    bare = _stored(app, "no status")
    null = _stored(app, "status null", status=None, severity="high")
    busy = new_case(app, router, title="in progress", status="in_progress")
    return made, bare, null, busy


def _titles(app, router, query="", **options):
    body = call(app, router, "GET", "/v1/cases" + query, **options).json_body()
    return [item["title"] for item in body["items"]], body["total"]


def test_the_open_cases_hold_a_case_that_has_no_status():
    app, router = make()
    _three(app, router)
    everything = call(app, router, "GET", "/v1/cases").json_body()
    shown = {item["title"]: item["status"] for item in everything["items"]}
    assert shown == {"made by the API": "open", "no status": "open", "status null": "open",
                     "in progress": "in_progress"}
    titles, total = _titles(app, router, "?status=open")
    assert (titles, total) == (["status null", "no status", "made by the API"], 3), (
        "the list shows these cases as open: %s; with status=open it lists %s and counts %s"
        % (sorted(name for name, status in shown.items() if status == "open"), titles, total))


def test_another_status_does_not_hold_it():
    app, router = make()
    _three(app, router)
    assert _titles(app, router, "?status=in_progress") == (["in progress"], 1)
    assert _titles(app, router, "?status=resolved") == ([], 0)
    assert _titles(app, router, "?status=in_progress&status=resolved") == (["in progress"], 1)
    assert _titles(app, router, "?status=resolved&status=open") == (
        ["status null", "no status", "made by the API"], 3)
    assert _titles(app, router, "?status=open&status=in_progress&status=resolved") == (
        ["in progress", "status null", "no status", "made by the API"], 4)


def test_the_other_filters_still_narrow_it():
    app, router = make()
    _three(app, router)
    _stored(app, "owned", owner="ana", tags=["aws"])
    assert _titles(app, router, "?status=open&severity=high") == (["status null"], 1)
    assert _titles(app, router, "?status=open&owner=ana") == (["owned"], 1)
    assert _titles(app, router, "?status=open&tag=aws") == (["owned"], 1)
    assert _titles(app, router, "?status=open&q=NO+STATUS") == (["no status"], 1)
    assert _titles(app, router, "?status=in_progress&owner=ana") == ([], 0)


def test_the_pages_of_the_open_cases_reach_it():
    app, router = make()
    for number in range(7):
        if number % 2:
            _stored(app, "bare %d" % number)
        else:
            new_case(app, router, title="made %d" % number)
    new_case(app, router, title="done", status="resolved", resolution="Nothing to do.")
    seen, cursor = [], ""
    while cursor is not None:
        body = call(app, router, "GET", "/v1/cases?status=open&limit=2" + cursor).json_body()
        seen += [item["title"] for item in body["items"]]
        assert body["total"] == 7
        cursor = "&cursor=" + body["next"] if body["next"] else None
    assert seen == ["made 6", "bare 5", "made 4", "bare 3", "made 2", "bare 1", "made 0"]


def test_a_caller_with_a_limited_scope_finds_it_as_well():
    """Their list is read case by case; the filter of the store is the same one."""
    app, router = make()
    _three(app, router)
    app.store.create("roles", {"name": "prod-only", "permissions": ["cases:read"],
                               "indexes": ["prod"]})
    limited = user(app, "pat", ["prod-only"])
    titles, total = _titles(app, router, "?status=open", principal=limited)
    assert (titles, total) == (["status null", "no status", "made by the API"], 3)
    assert _titles(app, router, "?status=in_progress", principal=limited) == (
        ["in progress"], 1)


def test_the_manager_counts_what_it_lists():
    app, router = make()
    _three(app, router)
    cases = app.service("cases")
    for wanted, count in ((["open"], 3), (["in_progress"], 1), (["open", "in_progress"], 4),
                          ([], 4), (["resolved"], 0)):
        items, cursor = cases.list(status=wanted)
        assert (len(items), cursor, cases.count(status=wanted)) == (count, None, count), wanted
