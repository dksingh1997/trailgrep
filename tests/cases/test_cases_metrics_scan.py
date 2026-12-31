"""The case figures (`GET /v1/cases/metrics`) are made of a bounded number of the newest
cases, the bound is a setting, and the answer says when it was reached.

docs/site/triage/cases.md: "The case figures read the newest 20,000 cases. With more,
`partial` is `true` and `note` says how many were read."

The number was fixed in the code: a team with more cases than that could not have
figures of all its cases, only be told that it had not. And the cases were read 500 at a
time without regard to the number, which went unnoticed while the number was a multiple
of 500: any other bound read on to the next multiple, so the figures were made of more
cases than the bound in force and the note named a number nobody had set.
"""

from test_cases_routes import make, new_alert, user

from trailgrep.api.routes import cases as routes
from trailgrep.api.testing import call


def _cases(count, hidden=()):
    """`count` cases, newest last. The ones numbered in `hidden` link an alert that does
    not say which index its events came from, so a caller with a limited scope may not
    see them (`Visibility.case`)."""
    app, router = make()
    cases = app.service("cases")
    made = []
    with app.store.transaction():
        for number in range(count):
            body = {"title": "Case %04d" % number}
            if number in hidden:
                body["alerts"] = [new_alert(app, title="Elsewhere %d" % number).id]
            made.append(cases.create(body).id)
    return app, router, made


def _figures(app, router, principal=None):
    response = call(app, router, "GET", "/v1/cases/metrics?start=all", principal=principal)
    assert response.status == 200, response.json_body()
    return response.json_body()


def test_the_number_of_cases_the_figures_read_is_a_setting(monkeypatch):
    assert routes.METRICS_SCAN_VARIABLE == "TRAILGREP_CASES_METRICS_SCAN"
    # What the module holds is what the variable said when the program started.
    assert routes.METRICS_SCAN == routes._metrics_scan()
    monkeypatch.delenv(routes.METRICS_SCAN_VARIABLE, raising=False)
    assert routes._metrics_scan() == routes.DEFAULT_METRICS_SCAN == 20000
    for text, expected in (("50000", 50000), (" 100 ", 100), ("99", 100), ("0", 100),
                           ("-7", 100), ("1000000", 1000000), ("1000001", 1000000),
                           ("many", 20000), ("", 20000), ("7.5", 20000)):
        monkeypatch.setenv(routes.METRICS_SCAN_VARIABLE, text)
        assert routes._metrics_scan() == expected, text


def test_the_figures_are_of_as_many_cases_as_the_bound_and_say_so(monkeypatch):
    app, router, made = _cases(7)
    monkeypatch.setattr(routes, "METRICS_SCAN", 5)
    body = _figures(app, router)
    assert (body["cases"], body["opened"], body["open_now"]["total"]) == (5, 5, 5), (
        "the bound is 5 cases and the figures were made of %d, partial=%r"
        % (body["cases"], body["partial"]))
    assert body["partial"] is True
    assert body["note"] == ("Only the newest 5 cases were read; older cases are not in these "
                            "figures.")


def test_as_many_cases_as_the_bound_are_all_of_them(monkeypatch):
    """The boundary: nothing is said to be missing while nothing is."""
    app, router, made = _cases(5)
    monkeypatch.setattr(routes, "METRICS_SCAN", 5)
    body = _figures(app, router)
    assert body["cases"] == 5 and body["partial"] is False and body["note"] is None
    app.service("cases").create({"title": "One more"})
    body = _figures(app, router)
    assert body["cases"] == 5 and body["partial"] is True
    monkeypatch.setattr(routes, "METRICS_SCAN", 6)
    body = _figures(app, router)
    assert body["cases"] == 6 and body["partial"] is False and body["note"] is None


def test_the_bound_holds_over_several_reads(monkeypatch):
    """The cases come from the store a page at a time. Each read asks for no more than
    is left of the bound."""
    app, router, made = _cases(7)
    monkeypatch.setattr(routes, "METRICS_SCAN", 5)
    real = app.services["cases"].list
    asked = []

    def two_at_a_time(**criteria):
        asked.append(criteria["limit"])
        return real(**dict(criteria, limit=min(2, criteria["limit"])))

    monkeypatch.setattr(app.services["cases"], "list", two_at_a_time)
    body = _figures(app, router)
    assert asked == [5, 3, 1], asked
    assert body["cases"] == 5 and body["partial"] is True
    assert body["note"].startswith("Only the newest 5 cases were read")


def test_a_caller_with_a_limited_scope_is_told_as_well(monkeypatch):
    """The bound is on the cases read. A caller who may see some of them gets figures of
    those, and the same word that older cases were not read."""
    app, router, made = _cases(7, hidden=(5, 6))
    app.store.create("roles", {"name": "prod-cases", "permissions": ["cases:read"],
                               "indexes": ["prod"]})
    scoped = user(app, "pat", ["prod-cases"])
    monkeypatch.setattr(routes, "METRICS_SCAN", 5)
    body = _figures(app, router, principal=scoped)
    # The newest five are the cases 6, 5, 4, 3 and 2; two of them are not theirs to see.
    assert body["cases"] == 3 and body["partial"] is True
    assert body["note"] == ("Only the newest 5 cases were read; older cases are not in these "
                            "figures.")
    monkeypatch.setattr(routes, "METRICS_SCAN", 7)
    body = _figures(app, router, principal=scoped)
    assert body["cases"] == 5 and body["partial"] is False and body["note"] is None
