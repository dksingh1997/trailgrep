"""The lists of playbook runs for a caller whose role limits the data: read to the end,
by a position in the order, like the lists of alerts and cases.

docs/site/api/paging.md: "A `next` of null means that you have read everything" and, of
a cursor, "Sent with other filters, or damaged, it is refused".

`GET /v1/playbook-runs` and `GET /v1/playbooks/{id}/runs` used to read up to 5,000
matching runs for such a caller, keep the ones they may see and page over that copy by
the id of the last run shown. With more runs than that the list ended there with
`next: null`; when the run of the cursor had left the list the next page started again
at the first run; and any text was taken as a cursor.
"""

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import playbooks as routes
from trailgrep.api.testing import call

from respond_helpers import alert, make, note_step, person, playbook
from test_respond_routes import _limited, _origin


@pytest.fixture
def site():
    app, _service, _clock, _wire = make()
    router = Router()
    routes.register(router)
    dana, tomas = person(app, "dana", "admin"), person(app, "tomas", "analyst")
    made = call(app, router, "POST", "/v1/playbooks",
                playbook(note_step(), max_runs_per_hour=100), principal=dana)
    assert made.status == 201, made.json_body()
    return app, router, made.json_body()["id"], tomas, _limited(app, "lena", "okta-only")


def _runs(site, shape):
    """One run per letter, oldest first: `o` for an alert of the okta index, which lena
    may see, `c` for one of cloudtrail, which she may not. The ids, oldest first."""
    app, router, ident, tomas, _lena = site
    made = []
    for number, letter in enumerate(shape):
        found = alert(app, **_origin("okta" if letter == "o" else "cloudtrail",
                                     "user%d@example.com" % number))
        run = call(app, router, "POST", "/v1/playbooks/%s/run" % ident, {"alert_id": found.id},
                   principal=tomas)
        assert run.status == 201, run.json_body()
        made.append((letter, run.json_body()["id"], found.id))
    return made


def _walk(site, path, limit=2, between=None):
    """Follow `next` to the end as lena: the ids seen, page by page."""
    app, router, _ident, _tomas, lena = site
    pages, cursor = [], None
    for _ in range(100):
        url = "%s%slimit=%d" % (path, "&" if "?" in path else "?", limit)
        if cursor:
            url += "&cursor=" + cursor
        body = call(app, router, "GET", url, principal=lena).json_body()
        pages.append([item["id"] for item in body["items"]])
        cursor = body["next"]
        if cursor is None:
            return pages, body
        if between is not None:
            between(pages)
    raise AssertionError("the list did not end: %r" % (pages,))


def _visible(made):
    return [ident for letter, ident, _alert in reversed(made) if letter == "o"]


@pytest.mark.parametrize("path", ["/v1/playbook-runs", "/v1/playbooks/%s/runs"])
def test_a_scoped_caller_reads_every_run_they_may_see_once(site, path):
    made = _runs(site, "ococcoocoo")
    path = path % site[2] if "%s" in path else path
    pages, last = _walk(site, path)
    seen = [ident for page in pages for ident in page]
    assert seen == _visible(made)
    assert all(len(page) <= 2 for page in pages) and last["total"] == 6
    assert "partial" not in last


def test_a_scoped_caller_is_not_given_a_run_twice_when_the_run_of_the_cursor_is_gone(site):
    """The alert of the last run of a page is deleted before the next page is asked for:
    that run is no longer shown. The next page goes on after it; it used to start again
    at the first run."""
    app = site[0]
    made = _runs(site, "oooooo")
    alerts = dict((ident, alert_id) for _letter, ident, alert_id in made)

    def drop_the_last_one_shown(pages):
        if len(pages) == 1:
            app.store.delete("alerts", alerts[pages[0][-1]])

    pages, _last = _walk(site, "/v1/playbook-runs", between=drop_the_last_one_shown)
    seen = [ident for page in pages for ident in page]
    assert seen == _visible(made), "every run once, in order: %r" % (pages,)


@pytest.mark.parametrize("cursor", ["garbage", "run_never_existed", "o2", "%20x"])
def test_a_cursor_that_no_list_gave_out_is_refused_for_a_scoped_caller(site, cursor):
    app, router, _ident, tomas, lena = site
    made = _runs(site, "ooo")
    for who in (lena, tomas):
        answer = call(app, router, "GET", "/v1/playbook-runs?limit=2&cursor=" + cursor,
                      principal=who)
        assert answer.status == 400, (who, answer.json_body())
    # A real id is no cursor either, and the cursor of one filter is refused by another.
    assert call(app, router, "GET", "/v1/playbook-runs?limit=2&cursor=" + made[0][1],
                principal=lena).status == 400
    first = call(app, router, "GET", "/v1/playbook-runs?limit=2", principal=lena).json_body()
    assert call(app, router, "GET", "/v1/playbook-runs?limit=2&status=failed&cursor="
                + first["next"], principal=lena).status == 400


def test_more_runs_than_one_call_reads_are_still_reached_and_the_total_says_so(
        site, monkeypatch):
    """With room for four runs a call: the pages are short or empty and carry `next`,
    following it reaches every run, and `total` says that it is of a part."""
    monkeypatch.setattr(routes, "RUN_SCAN", 4)
    made = _runs(site, "ooccccccoco")
    pages, last = _walk(site, "/v1/playbook-runs", limit=3)
    seen = [ident for page in pages for ident in page]
    assert seen == _visible(made), pages
    assert [] in pages, "a call that read four runs she may not see: an empty page with a next"
    app, router, _ident, _tomas, lena = site
    first = call(app, router, "GET", "/v1/playbook-runs?limit=3", principal=lena).json_body()
    assert first["total"] == 2 and first["partial"] is True and "4" in first["note"]
    assert first["next"] is not None
    # Exactly as many as there are is whole.
    monkeypatch.setattr(routes, "RUN_SCAN", len(made))
    whole = call(app, router, "GET", "/v1/playbook-runs?limit=3", principal=lena).json_body()
    assert whole["total"] == 4 and "partial" not in whole


def test_the_scan_is_a_setting_with_a_default_and_a_range(monkeypatch):
    assert routes.RUN_SCAN_VARIABLE == "TRAILGREP_PLAYBOOK_RUNS_SCOPE_SCAN"
    monkeypatch.delenv(routes.RUN_SCAN_VARIABLE, raising=False)
    assert routes._run_scan() == routes.DEFAULT_RUN_SCAN == 5000
    for text, expected in (("2500", 2500), (" 500 ", 500), ("99", 100), ("0", 100), ("-1", 100),
                           ("2000000", 1000000), ("lots", 5000), ("", 5000), ("1.5", 5000)):
        monkeypatch.setenv(routes.RUN_SCAN_VARIABLE, text)
        assert routes._run_scan() == expected, text
