"""A report holds a dashboard only for people who may see that dashboard.

Dashboards have an owner and are shared with some people (`trailgrep.dashboards.sharing`).
Three moments are checked: when a report is saved (as its owner), when it runs (as the
account the run is made as, which is the owner for a scheduled run), and when a kept run
is read (as the reader). A section holds its own query text and cannot name a saved
query, so there is nothing of a saved query for a report to pass on.
"""

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import reports as routes
from trailgrep.api.testing import call
from trailgrep.dashboards.service import create as dashboards
from trailgrep.reports import render, summary
from trailgrep.store import ValidationError
from test_reports_service import DAY, NOW, caller, make, person, report

PANELS = [{"title": "Secret panel", "query": "* | count", "chart": "stat"},
          {"title": "Secret actions", "query": "* | stats count() by ecs.event.action",
           "chart": "bar"}]


@pytest.fixture
def site():
    app, service, clock, wire = make()
    app.services["dashboards"] = boards = dashboards(app)
    router = Router()
    routes.register(router)
    people = {"ana": person(app, "ana", "analyst"), "bob": person(app, "bob", "analyst"),
              "root": person(app, "root", "admin")}
    return app, service, clock, boards, router, people


def board(boards, owner, **sharing):
    body = {"name": "Secret board", "panels": PANELS}
    body.update(sharing)
    return boards.create(body, actor=owner)


def with_board(found, **changes):
    return report(range={"start": "-1h", "end": "now"}, sections=[
        {"title": "Events", "query": "* | count", "kind": "stat"},
        {"dashboard_id": found.id}], **changes)


def share(boards, found, owner, **sharing):
    return boards.update(found.id, sharing, actor=owner, partial=True, viewer=owner)


def refused(call_it, *args, **kwargs):
    with pytest.raises(ValidationError) as caught:
        call_it(*args, **kwargs)
    return caught.value


# ------------------------------------------------------------------- when it is saved

def test_a_report_is_saved_only_with_dashboards_its_owner_may_see(site):
    app, service, _clock, boards, _router, people = site
    private = board(boards, people["ana"], visibility="private")
    error = refused(service.create, with_board(private), actor=people["bob"])
    assert error.field == "sections.1.dashboard_id"
    assert "does not exist, or that is not shared with you" in str(error)
    assert "Secret" not in str(error)                   # the name is not given away
    # the same words as for an id that is not there: saving is not a way to find out
    missing = refused(service.create, report(sections=[{"dashboard_id": "dash_nope"}]),
                      actor=people["bob"])
    assert str(missing).replace("dash_nope", private.id).replace("sections.0", "sections.1") \
        == str(error)
    assert app.store.list_all("reports") == []
    # its owner may, and so may an administrator, who can see every dashboard
    assert service.create(with_board(private), actor=people["ana"]).id
    assert service.create(with_board(private, name="Root's"), actor=people["root"]).id


def test_sharing_decides_and_a_change_or_a_preview_is_checked_too(site):
    app, service, _clock, boards, _router, people = site
    private = board(boards, people["ana"], visibility="private")
    mine = service.create(report(name="Bob's"), actor=people["bob"])
    for partial in (True, False):
        error = refused(service.update, mine.id, with_board(private, name="Bob's"),
                        actor=people["bob"], partial=partial)
        assert error.field == "sections.1.dashboard_id"
    assert refused(service.preview, caller(app, people["bob"]),
                   with_board(private)).field == "sections.1.dashboard_id"
    assert [section.get("dashboard_id") for section in
            service.get(mine.id).body["sections"]] == [None, None]
    share(boards, private, people["ana"], visibility="roles", shared_with_roles=["analyst"])
    changed = service.update(mine.id, with_board(private, name="Bob's"), actor=people["bob"])
    assert changed.body["sections"][1]["dashboard_id"] == private.id
    assert service.preview(caller(app, people["bob"]), with_board(private))["errors"] == 0


# --------------------------------------------------------------------- when it runs

def test_a_dashboard_that_became_private_is_left_out_and_never_rendered(site):
    app, service, clock, boards, _router, people = site
    shared = board(boards, people["ana"], visibility="workspace")
    record = service.create(with_board(shared, format="json"), actor=people["bob"])
    clock.now = NOW + DAY
    first = service.tick()[0]
    assert first["status"] == "succeeded" and first["skipped"] == []
    assert [entry["id"] for entry in first["dashboards"]] == [shared.id]
    assert "Secret panel" in service.download(record.id, first["id"])[2].decode("utf-8")

    share(boards, shared, people["ana"], visibility="private")
    clock.now = NOW + 2 * DAY
    second = service.tick()[0]
    # left out, with the reason; the rest of the report still ran and nothing failed
    assert second["status"] == "succeeded" and second["errors"] == 0
    assert second["error"] is None and second["dashboards"] == []
    assert second["skipped"] == [{
        "id": "sec_02", "title": "Dashboard",
        "note": "This dashboard is not visible to the report's owner (bob), so it was left "
                "out of this run. Ask the dashboard's owner to share it, or take the "
                "section out of the report."}]
    kept = service.download(record.id, second["id"])[2].decode("utf-8")
    assert "Secret" not in kept and "not visible to the report's owner (bob)" in kept
    assert '"title": "Events"' in kept and '"status": "ok"' in kept   # the rest is there


@pytest.mark.parametrize("fmt, marker", [
    ("html", "Left out of this run: This dashboard is not visible to the report"),
    ("csv", "left_out"), ("json", '"status": "skipped"')])
def test_every_format_prints_the_note_in_place_of_the_dashboard(site, fmt, marker):
    app, service, clock, boards, _router, people = site
    shared = board(boards, people["ana"], visibility="workspace")
    record = service.create(with_board(shared, format=fmt), actor=people["bob"])
    share(boards, shared, people["ana"], visibility="private")
    clock.now = NOW + DAY
    run = service.tick()[0]
    assert run["status"] == "succeeded" and len(run["skipped"]) == 1
    data = service.download(record.id, run["id"])[2]
    text = data.decode("utf-8", "replace")
    assert marker in text and "Secret" not in text
    assert b"Secret" not in data                         # also inside the zip of CSV files


def test_run_now_and_the_summary_name_the_account_that_may_not_see_it(site):
    app, service, _clock, boards, _router, people = site
    mine = board(boards, people["ana"], visibility="private")
    record = service.create(with_board(mine, format="json"), actor=people["ana"])
    # the owner runs it: the dashboard is in the output
    own = service.run_now(caller(app, people["ana"]), record.id)
    assert own["skipped"] == [] and [entry["id"] for entry in own["dashboards"]] == [mine.id]
    # someone else runs it with their own access: it is left out for them
    other = service.run_now(caller(app, people["bob"]), record.id)
    assert other["status"] == "succeeded" and other["dashboards"] == []
    assert other["skipped"][0]["note"].startswith(
        "This dashboard is not visible to bob, the account this run was made as, so it was "
        "left out")
    assert "Secret" not in service.download(record.id, other["id"])[2].decode("utf-8")
    # the line a chat channel gets says so too, and holds nothing of the dashboard
    document = service.runner.document(caller(app, people["bob"]), record.body, NOW,
                                       ran_as="bob")
    lines = [summary.headline(section) for section in document["sections"]]
    assert lines[0] == "Events: 30"
    assert lines[1].startswith("Dashboard: left out (This dashboard is not visible to bob")
    assert document["errors"] == 0 and document["skipped"] == 1
    assert "Secret" not in render.render_html(document).decode("utf-8")


def test_a_deleted_dashboard_still_fails_the_run_as_before(site):
    app, service, clock, boards, _router, people = site
    shared = board(boards, people["ana"], visibility="workspace")
    service.create(with_board(shared), actor=people["bob"])
    boards.delete(shared.id, actor=people["ana"], viewer=people["ana"])
    clock.now = NOW + DAY
    run = service.tick()[0]
    assert run["status"] == "failed" and run["skipped"] == [] and shared.id in run["error"]


# ------------------------------------------------------------------ when a run is read

def test_a_run_that_holds_a_dashboard_is_read_only_by_those_who_may_see_it(site):
    app, service, clock, boards, router, people = site
    mine = board(boards, people["ana"], visibility="private")
    record = service.create(with_board(mine), actor=people["ana"])
    clock.now = NOW + DAY
    run = service.tick()[0]
    assert run["status"] == "succeeded"
    path = "/v1/reports/%s/runs/%s" % (record.id, run["id"])

    seen = call(app, router, "GET", path, principal=people["bob"]).json_body()
    assert seen["readable"] is False and seen["download"] is None
    assert seen["not_readable_reason"].startswith(
        "This run holds a dashboard that is not shared with you")
    assert "dashboards" not in seen and "scope" not in seen     # how it is shared stays here
    listed = call(app, router, "GET", "/v1/reports/%s/runs" % record.id,
                  principal=people["bob"]).json_body()["items"][0]
    assert listed["readable"] is False and listed["download"] is None
    refused_download = call(app, router, "GET", path + "/download", principal=people["bob"])
    assert refused_download.status == 403
    error = refused_download.json_body()["error"]
    assert (error["code"], error["reason"]) == ("run_not_readable", "dashboard")
    assert "Secret" not in str(refused_download.json_body())

    for name in ("ana", "root"):                      # its owner, and an administrator
        mine_seen = call(app, router, "GET", path, principal=people[name]).json_body()
        assert mine_seen["readable"] is True and mine_seen["download"], name
        assert call(app, router, "GET", path + "/download",
                    principal=people[name]).status == 200

    # sharing the dashboard with bob's role opens the run to him; taking it back closes it
    share(boards, mine, people["ana"], visibility="roles", shared_with_roles=["analyst"])
    assert call(app, router, "GET", path, principal=people["bob"]).json_body()["readable"]
    assert call(app, router, "GET", path + "/download", principal=people["bob"]).status == 200
    share(boards, mine, people["ana"], visibility="private")
    assert call(app, router, "GET", path + "/download", principal=people["bob"]).status == 403


def test_a_deleted_dashboard_is_judged_as_it_was_shared_when_the_run_was_made(site):
    app, service, clock, boards, _router, people = site
    private = board(boards, people["ana"], visibility="private")
    public = boards.create({"name": "Open board", "panels": PANELS}, actor=people["ana"])
    closed = service.create(with_board(private, name="Closed"), actor=people["ana"])
    opened = service.create(with_board(public, name="Open"), actor=people["ana"])
    clock.now = NOW + DAY
    runs = {run["report_name"]: run for run in service.tick()}
    for found in (private, public):
        boards.delete(found.id, actor=people["ana"], viewer=people["ana"])
    bob, ana = caller(app, people["bob"]), caller(app, people["ana"])
    assert service.not_readable(bob, runs["Closed"]) == "dashboard"
    assert service.not_readable(ana, runs["Closed"]) is None
    assert service.not_readable(bob, runs["Open"]) is None
    assert closed.id != opened.id


def test_a_run_kept_before_runs_listed_their_dashboards_follows_the_report(site):
    app, service, clock, boards, _router, people = site
    mine = board(boards, people["ana"], visibility="private")
    record = service.create(with_board(mine), actor=people["ana"])
    old = dict(service.run_now(caller(app, people["ana"]), record.id))
    del old["dashboards"]
    assert service.not_readable(caller(app, people["bob"]), old) == "dashboard"
    assert service.readable(caller(app, people["ana"]), old) is True
    assert service.readable(caller(app), old) is True            # the server itself
    plain = dict(service.run_now(caller(app, people["bob"]),
                                 service.create(report(name="Plain"), actor=people["bob"]).id))
    assert plain["dashboards"] == [] and service.readable(caller(app, people["ana"]), plain)


# --------------------------------------------------------------------- saved queries

def test_a_section_cannot_name_a_saved_query_so_there_is_none_to_pass_on(site):
    """A section holds its own query text. If a section ever learns to name a saved
    query, this fails, and the checks above are then owed for it as well
    (`trailgrep.dashboards.savedsharing`)."""
    app, service, _clock, _boards, _router, people = site
    for key in ("saved_query_id", "saved_query", "saved_id"):
        error = refused(service.create, report(sections=[{key: "sq_private"}]),
                        actor=people["bob"])
        assert error.field == "sections.0.%s" % key
        assert "has an unknown key" in str(error)
    from trailgrep.reports import model
    assert not [key for key in model._SECTION_KEYS if "saved" in key]
