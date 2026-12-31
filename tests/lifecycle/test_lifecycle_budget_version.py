"""The ingest budget is saved from the version it was read at, like any other setting.

`PUT /v1/usage/budget` replaces the whole budget: the monthly figure, the warning
marks, what happens at the ceiling, the destination that is told and the daily caps of
single connections. Whoever changes one of them sends the others back as they read
them. So two people who read the same budget and each change one thing undid each
other: the save that came second wrote the other one's part back as it was before,
and both were answered 200.

`GET` gives the `version` of the budget (0 while none was ever saved) and `PUT` takes
it: the budget is replaced only while it is still at that version. The second of two
savers is answered 409 `version_conflict` with `expected` and `actual`, which is what
`PUT /v1/settings/{name}` answers, and nothing is stored.

What a save replaces is read in the store transaction that writes it, so the audit
event of a save says what it did replace, also for a caller that sends no `version`.

The savers here do what the Usage page does: they send back the `version` the view
gave them, when it gave one. "At the same moment" is forced: the other save is sent
from inside the first, either right before the first one has its turn at the store
(from the same server), or after it has read what it replaces and before it writes
(from a second server process on the same data directory, which does not wait).
Nothing sleeps.
"""

import os

import pytest
from lifecycle_testlib import data, error, stamp

from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.lifecycle.budget import SETTING
from trailgrep.store import Store

URL = "/v1/usage/budget"
GB = 1000000000
SECRET = "test-secret-key-for-fake-app-0001"        # the key `FakeApp` gives its store


def routed():
    from trailgrep.api.routes import admin, lifecycle
    router = Router()
    for module in (lifecycle, admin):
        module.register(router)
    return router


@pytest.fixture
def app(clock, tmp_path):
    """The app of these tests keeps its store in a file, so that a second server
    process can open it."""
    made = FakeApp(tmp_path, now=clock)
    yield made
    made.store.close()


@pytest.fixture
def api(app):
    router = routed()

    def send(method, url, body=None):
        return call(app, router, method, url, body)
    return send


@pytest.fixture
def elsewhere(app, clock, tmp_path):
    """`elsewhere(method, url, body)`: the same request to a second server process on
    the data directory of `app`. Its store does not wait for a writer."""
    store = Store(os.path.join(str(tmp_path), "trailgrep.db"), secret_key=SECRET,
                  busy_timeout=0.0)
    other, router = FakeApp(tmp_path, store=store, now=clock), routed()
    yield lambda method, url, body=None: call(other, router, method, url, body)
    store.close()


@pytest.fixture
def cap(app):
    made = app.store.create("connections", {"name": "Trail", "method": "s3", "index": "main",
                                            "source_type": "aws:cloudtrail"})
    return {"connection_id": made.id, "daily_gb": 5.0}


def page_save(send, view, **changes):
    """Save as the Usage page does: the budget as the page read it, with what the
    person changed, and the version the page read it at when the view gave one."""
    body = dict(view["budget"] or {"monthly_gb": None})
    body.update(changes)
    if "version" in view:
        body["version"] = view["version"]
    return send("PUT", URL, body)


def inside(monkeypatch, owner, name, gap, when=None):
    """Run `gap()` once, right before the first call of `owner.name` that `when`
    accepts."""
    real, state = getattr(owner, name), {"ran": False}

    def wrapped(*args, **kwargs):
        if not state["ran"] and (when is None or when(*args, **kwargs)):
            state["ran"] = True
            gap()
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, name, wrapped)
    return state


def before_its_turn(monkeypatch, app, gap):
    """Run `gap()` once, right before the next request of `app` takes the write lock of
    the store: what `gap` does is done in full before that request reads anything it
    writes back."""
    return inside(monkeypatch, app.store, "transaction", gap, when=lambda wait=True: bool(wait))


def before_the_write(monkeypatch, app, gap):
    """Run `gap()` once, right before `app` writes the budget: after it read what it
    replaces."""
    return inside(monkeypatch, app.store, "set_setting", gap,
                  when=lambda name, *args, **kwargs: name == SETTING)


def budget(api):
    return data(api("GET", URL))["budget"]


def updates(app):
    return [item for item in app.audit_log if item["action"] == "budget.update"]


def test_the_view_gives_the_version_of_the_budget(api):
    assert data(api("GET", URL))["version"] == 0             # none was ever saved
    saved = data(api("PUT", URL, {"monthly_gb": 100}))
    assert saved["version"] == 1 and data(api("GET", URL))["version"] == 1
    again = api("PUT", URL, {"monthly_gb": 200, "version": 1})
    assert again.status == 200 and data(again)["version"] == 2
    removed = api("PUT", URL, {"monthly_gb": None, "version": 2})
    assert data(removed)["budget"] is None and data(removed)["version"] == 3


def test_a_page_that_was_open_does_not_undo_what_someone_else_saved(api, app, cap):
    """Ann and Bo both have the Usage page open on a budget of 100 GB. Ann gives one
    connection a daily cap. Bo, whose page shows no cap, raises the monthly figure."""
    assert api("PUT", URL, {"monthly_gb": 100}).status == 200
    ann = bo = data(api("GET", URL))
    assert page_save(api, ann, connection_caps=[cap]).status == 200

    late = page_save(api, bo, monthly_gb=150)

    kept = budget(api)
    assert (late.status, kept["monthly_gb"], kept["connection_caps"]) == (409, 100.0, [cap]), (
        "the save from the page that was open answered %d: the budget is %s GB and the "
        "daily cap that was added meanwhile is %s"
        % (late.status, kept["monthly_gb"], "there" if kept["connection_caps"] else "gone"))
    refused = error(late)
    assert (refused["code"], refused["expected"], refused["actual"]) == (
        "version_conflict", 1, 2)
    assert len(updates(app)) == 2                           # the first save and Ann's
    # With the budget read again, the change goes in on top of Ann's.
    assert page_save(api, data(api("GET", URL)), monthly_gb=150).status == 200
    assert budget(api)["monthly_gb"] == 150.0 and budget(api)["connection_caps"] == [cap]


def test_two_saves_at_the_same_moment(api, app, cap, monkeypatch):
    """Bo's save is on its way, checked and not yet at the store, when Ann's is
    answered."""
    assert api("PUT", URL, {"monthly_gb": 100}).status == 200
    ann = bo = data(api("GET", URL))
    answers = {}
    state = before_its_turn(monkeypatch, app, lambda: answers.update(
        ann=page_save(api, ann, connection_caps=[cap])))

    late = page_save(api, bo, monthly_gb=150)

    assert state["ran"] and answers["ann"].status == 200, data(answers["ann"])
    kept = budget(api)
    assert (late.status, kept["monthly_gb"], kept["connection_caps"]) == (409, 100.0, [cap]), (
        "both saves were sent at the same moment; the first was answered 200 and the "
        "second %d: the budget is %s GB and the daily cap of the first is %s"
        % (late.status, kept["monthly_gb"], "there" if kept["connection_caps"] else "gone"))
    assert error(late)["code"] == "version_conflict"
    assert len(updates(app)) == 2                           # the first budget and Ann's


def test_another_server_process_waits_while_a_budget_is_saved(
        api, app, elsewhere, cap, monkeypatch):
    """Bo's save has read what it replaces and has not written yet when Ann's arrives
    at another server process."""
    assert api("PUT", URL, {"monthly_gb": 100}).status == 200
    ann = bo = data(api("GET", URL))
    answers = {}
    state = before_the_write(monkeypatch, app, lambda: answers.update(
        ann=page_save(elsewhere, ann, connection_caps=[cap])))

    first = page_save(api, bo, monthly_gb=150)

    assert state["ran"]
    kept = budget(api)
    assert (answers["ann"].status, first.status, kept["monthly_gb"]) == (503, 200, 150.0), (
        "a save reached another server process while this one was between reading the "
        "budget and writing it. It was answered %d and this one %d: the budget is %s GB "
        "and the daily cap of the other save is %s"
        % (answers["ann"].status, first.status, kept["monthly_gb"],
           "there" if kept["connection_caps"] else "gone"))
    assert error(answers["ann"])["code"] == "busy"
    # Ann is told to send it again. By then her page is older than Bo's save.
    again = page_save(elsewhere, ann, connection_caps=[cap])
    assert again.status == 409 and error(again)["code"] == "version_conflict"
    assert budget(api) == kept
    # With the budget read again, her cap goes in on top of Bo's figure.
    assert page_save(elsewhere, data(elsewhere("GET", URL)), connection_caps=[cap]).status == 200
    assert budget(api)["monthly_gb"] == 150.0 and budget(api)["connection_caps"] == [cap]


def test_the_audit_event_says_what_the_save_replaced(api, app, elsewhere, monkeypatch):
    """Two programs that send no `version`: the last one wins, as before. What the
    audit log says a save replaced is what it did replace."""
    assert api("PUT", URL, {"monthly_gb": 100}).status == 200
    seen = {}

    def meanwhile():
        seen["other"] = elsewhere("PUT", URL, {"monthly_gb": 300}).status
        seen["stored"] = app.store.get_setting(SETTING)["monthly_gb"]

    state = before_the_write(monkeypatch, app, meanwhile)

    assert api("PUT", URL, {"monthly_gb": 150}).status == 200

    said = updates(app)[-1]["detail"]["from"]["monthly_gb"]
    assert state["ran"] and said == seen["stored"], (
        "the audit event says that the save to 150 GB replaced a budget of %s GB. It "
        "replaced one of %s GB: a save at another server process was answered %d "
        "between its read and its write" % (said, seen["stored"], seen["other"]))
    assert budget(api)["monthly_gb"] == 150.0


def test_the_first_budget_is_saved_once(api, cap):
    """Nobody has saved a budget yet, and two people set one up: `version` 0."""
    ann = bo = data(api("GET", URL))
    assert page_save(api, ann, monthly_gb=500).status == 200

    late = page_save(api, bo, monthly_gb=50, on_exceed="pause")

    kept = budget(api)
    assert (late.status, kept["monthly_gb"], kept["on_exceed"]) == (409, 500.0, "notify"), (
        late.status, kept)
    assert (error(late)["expected"], error(late)["actual"]) == (0, 1)


def test_removing_the_budget_from_an_old_page_is_refused(api, cap):
    assert api("PUT", URL, {"monthly_gb": 100}).status == 200
    old = data(api("GET", URL))
    assert page_save(api, old, connection_caps=[cap]).status == 200

    late = page_save(api, old, monthly_gb=None)

    assert late.status == 409 and budget(api)["connection_caps"] == [cap], (late.status,
                                                                          budget(api))


def test_a_refused_save_does_nothing_else(api, app, cap):
    """The refused budget would have been used up already: nothing is announced and
    nothing is paused for a budget that was not stored."""
    app.store.add_usage(index="main", source="aws:cloudtrail", bytes_ingested=60 * GB,
                        when=stamp(app.now()))
    assert api("PUT", URL, {"monthly_gb": 100}).status == 200
    old = data(api("GET", URL))
    assert page_save(api, old, monthly_gb=200).status == 200
    events = len(app.audit_log)

    late = page_save(api, old, monthly_gb=50, on_exceed="pause")

    shown = data(api("GET", URL))
    assert late.status == 409 and shown["state"] == "ok" and shown["version"] == 2
    assert [item["action"] for item in app.audit_log[events:]] == []


def test_the_refusal_is_the_one_the_other_settings_give(api):
    assert api("PUT", URL, {"monthly_gb": 100}).status == 200
    assert api("PUT", "/v1/settings/spare", {"value": 1}).status == 200
    stale = api("PUT", URL, {"monthly_gb": 150, "version": 0})
    other = api("PUT", "/v1/settings/spare", {"value": 2, "version": 0})
    assert stale.status == other.status == 409
    assert sorted(error(stale)) == sorted(error(other))
    for name in ("code", "expected", "actual"):
        assert error(stale)[name] == error(other)[name], name


@pytest.mark.parametrize("wrong", ["1", 1.5, True, [1]])
def test_a_version_that_is_not_a_whole_number_is_refused(api, wrong):
    assert api("PUT", URL, {"monthly_gb": 100}).status == 200
    refused = api("PUT", URL, {"monthly_gb": 150, "version": wrong})
    assert refused.status == 400 and error(refused)["field"] == "version", data(refused)
    assert "integer" in error(refused)["message"]
    assert budget(api)["monthly_gb"] == 100.0


def test_without_a_version_the_budget_is_replaced_as_before(api, cap):
    """A caller that sends no `version` did not ask for the check: the last save wins."""
    assert api("PUT", URL, {"monthly_gb": 100, "connection_caps": [cap]}).status == 200
    assert api("PUT", URL, {"monthly_gb": 150}).status == 200
    assert budget(api) == {"monthly_gb": 150.0, "warn_at": [0.8, 1.0], "on_exceed": "notify",
                           "budget_sink_id": None, "connection_caps": []}
