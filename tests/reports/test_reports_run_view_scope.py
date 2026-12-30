"""The record of a run tells a caller who may not read its output that the run exists,
when it ran and how it ended, and nothing that was made from its data.

The reported shapes, on the real server app, whose `query` applies the restriction
filter. Ann's role hides every event of team b from her; a run that Olga made lists two
of them, and its record told Ann `cut: kept 2 of 7`. Pat reads the same data as Olga and
may not see her private dashboard; the record of a run that holds it gave him the title
of its panel, how many rows it returned and the name of its file.

`readable: false` only withheld the download. The run view now sends such a caller the
fields that are not made from data, and names the rest under `withheld`.
"""

import pytest

from trailgrep.api.http import Request
from trailgrep.api.router import Router
from trailgrep.api.routes import reports as routes
from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.dashboards.service import create as dashboards
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import ReportService
from test_reports_service import NOW, Wire

DAY = 86400.0
#: Everything a caller who may not read the output gets.
TOLD = {"id", "run_id", "report_id", "report_name", "trigger", "scheduled_for",
        "started_at", "finished_at", "status", "ran_as", "format", "period", "range",
        "readable", "download", "not_readable_reason", "withheld"}
WITHHELD = ["bytes", "complete", "cut", "delivery", "error", "errors", "files",
            "incomplete", "next_try", "skipped"]


@pytest.fixture
def site(tmp_path):
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App
    app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW + DAY,
              env={"TRAILGREP_SECRET_KEY": "test-secret-key-for-reports-0003"},
              service_modules=[], route_modules=[], log=lambda message: None)
    rows = [{"_time": "2026-12-22T07:%02d:00.000Z" % number,
             "team": "a" if number < 2 else "b", "user": {"name": "user%d" % number}}
            for number in range(9)]                     # 2 of team a, 7 of team b
    app.engine.add("main", rows)
    every = ["query:run", "dashboards:read", "dashboards:write"]
    app.store.create("roles", {"name": "team-a", "permissions": every, "indexes": ["main"],
                               "restriction_filter": "team=a"})
    app.store.create("roles", {"name": "all-teams", "permissions": every,
                               "indexes": ["main"]})
    people = {}
    for name, role in (("ann", "team-a"), ("olga", "all-teams"), ("pat", "all-teams")):
        user = app.auth.create_user(name, roles=[role])
        people[name] = Principal("user", user_id=user.id, username=name)
    service = ReportService(app, transport=Wire(), runs=RunLog())
    app.services["reports"] = service
    app.services["dashboards"] = dashboards(app)
    router = Router()
    routes.register(router)
    try:
        yield app, service, router, people
    finally:
        service.stop()
        app.close()


def _as(app, principal):
    found = Request.build("POST", "/v1/reports/x/run", principal=principal)
    found.access = app.access.context(principal)
    return found


def _report(sections, **changes):
    body = {"name": "Team review", "schedule": "daily 08:00", "timezone": "UTC",
            "format": "csv", "range": {"start": "-24h", "end": "now"}, "sections": sections}
    body.update(changes)
    return body


def _both(app, router, record, run, principal):
    """The run as the single-run route and as the list route give it to `principal`."""
    one = call(app, router, "GET", "/v1/reports/%s/runs/%s" % (record.id, run["id"]),
               principal=principal)
    many = call(app, router, "GET", "/v1/reports/%s/runs" % record.id, principal=principal)
    assert one.status == 200 and many.status == 200
    (listed,) = many.json_body()["items"]
    assert listed == one.json_body()            # the two routes answer the same
    return listed


def test_ann_cannot_count_the_events_of_team_b_herself(site):
    app, _, _, people = site
    result = app.query(_as(app, people["ann"]), "team=b | count", start="-24h", end="now")
    assert result.rows == [[0]]
    whole = app.query(_as(app, people["olga"]), "team=b | count", start="-24h", end="now")
    assert whole.rows == [[7]]


def test_a_run_made_under_a_wider_scope_does_not_tell_a_narrower_reader_its_counts(site):
    app, service, router, people = site
    record = service.create(_report([{"title": "Team b", "query": "team=b", "limit": 2}]),
                            actor=people["olga"])
    run = service.run_now(_as(app, people["olga"]), record.id, send=False)
    assert run["status"] == "succeeded" and run["cut"][0]["of"] == 7
    seen = _both(app, router, record, run, people["ann"])
    assert seen["readable"] is False and seen["download"] is None
    assert "olga's access to data" in seen["not_readable_reason"]
    assert set(seen) == TOLD and seen["withheld"] == WITHHELD
    assert "7" not in str({key: value for key, value in seen.items()
                           if key not in ("id", "run_id", "report_id", "started_at",
                                          "finished_at", "period",
                                          "not_readable_reason")})
    assert (seen["status"], seen["started_at"]) == ("succeeded", run["started_at"])


def test_a_run_that_holds_a_private_dashboard_does_not_name_its_panels_to_others(site):
    app, service, router, people = site
    boards = app.services["dashboards"]
    board = boards.create({"name": "Layoff plan", "visibility": "private", "panels": [
        {"title": "People on the layoff list", "query": "team=b | fields user.name",
         "chart": "table", "options": {"rows": 3}}]}, actor=people["olga"])
    record = service.create(_report([{"dashboard_id": board.id}]), actor=people["olga"])
    run = service.run_now(_as(app, people["olga"]), record.id, send=False)
    assert run["status"] == "succeeded" and run["cut"][0]["title"] == \
        "People on the layoff list"
    assert any("layoff" in item["name"] for item in run["files"])
    seen = _both(app, router, record, run, people["pat"])
    assert seen["readable"] is False and "not shared with you" in seen["not_readable_reason"]
    assert "layoff" not in str(seen).lower()
    assert set(seen) == TOLD and seen["withheld"] == WITHHELD


def test_the_reason_a_part_failed_is_not_told_either(site):
    """A failed run names the part that failed and the query's own words in `error`;
    both come from what the other account read."""
    app, service, router, people = site
    record = service.create(_report([
        {"title": "Team b by user", "query": "team=b | stats count() by user.name"},
        {"title": "Team b broken", "query": "team=b | stats count() by nothing | "
                                            "lookup no_such_table user.name"}]),
        actor=people["olga"])
    run = service.run_now(_as(app, people["olga"]), record.id, send=False)
    assert run["status"] == "failed" and "Team b broken" in run["error"]
    assert run["files"] and run["errors"] == 1
    seen = _both(app, router, record, run, people["ann"])
    assert seen["status"] == "failed" and seen["readable"] is False
    assert "error" not in seen and "errors" not in seen and "files" not in seen
    assert "broken" not in str(seen).lower() and "no_such_table" not in str(seen)


def test_what_a_sent_run_sent_is_not_told_to_the_narrow_reader(site):
    """`delivery` says what was sent where, `bytes` how large the output is, `complete`
    whether a part was cut: none is told to a caller under another scope. The status
    still says that the run was sent."""
    app, service, router, people = site
    app.store.create("sinks", {"name": "mail", "type": "email", "config": {
        "smtp_host": "smtp.example.com", "from": "trailgrep@example.com",
        "to": ["security@example.com"], "username": "mailer",
        "password": "s3cr3t-mail-pass"}})
    record = service.create(_report(
        [{"title": "Team b", "query": "team=b", "limit": 2}],
        delivery={"type": "email", "sink": "mail"}), actor=people["olga"])
    run = service.run_now(_as(app, people["olga"]), record.id)
    assert run["status"] == "delivered" and run["delivery"]["status"] == "delivered"
    seen = _both(app, router, record, run, people["ann"])
    assert seen["status"] == "delivered" and "delivery" not in seen
    assert "skipped" not in seen and "bytes" not in seen and "complete" not in seen


def test_who_may_read_the_output_still_gets_the_whole_record(site):
    """Olga made the run, and Pat reads the same data: both get the counts, the files
    and the download; the scope's name and the dashboards' sharing go to nobody."""
    app, service, router, people = site
    record = service.create(_report([{"title": "Team b", "query": "team=b", "limit": 2}]),
                            actor=people["olga"])
    run = service.run_now(_as(app, people["olga"]), record.id, send=False)
    for name in ("olga", "pat"):
        seen = _both(app, router, record, run, people[name])
        assert seen["readable"] is True and "withheld" not in seen
        assert seen["cut"] == run["cut"] and seen["files"] == run["files"]
        assert seen["download"] == "/v1/reports/%s/runs/%s/download" % (record.id, run["id"])
        assert "scope" not in seen and "dashboards" not in seen and "slot" not in seen
        assert "not_readable_reason" not in seen


def test_the_download_and_the_record_are_refused_by_the_same_rule(site):
    app, service, router, people = site
    record = service.create(_report([{"title": "Team b", "query": "team=b", "limit": 2}]),
                            actor=people["olga"])
    run = service.run_now(_as(app, people["olga"]), record.id, send=False)
    path = "/v1/reports/%s/runs/%s/download" % (record.id, run["id"])
    assert call(app, router, "GET", path, principal=people["ann"]).status == 403
    assert call(app, router, "GET", path, principal=people["olga"]).status == 200
    assert service.not_readable(_as(app, people["ann"]), run) == "scope"
    assert service.not_readable(_as(app, people["olga"]), run) is None


def test_the_run_ann_makes_herself_is_hers_to_read(site):
    """`POST .../run` answers with the same view: her own run is whole, and the list
    then holds one run she reads and one she does not."""
    app, service, router, people = site
    record = service.create(_report([{"title": "Team b", "query": "team=b", "limit": 2}]),
                            actor=people["olga"])
    service.run_now(_as(app, people["olga"]), record.id, send=False)
    mine = call(app, router, "POST", "/v1/reports/%s/run" % record.id,
                json_body={"deliver": False}, principal=people["ann"])
    assert mine.status == 200
    mine = mine.json_body()
    assert mine["readable"] is True and mine["cut"] == [] and mine["files"]
    listed = call(app, router, "GET", "/v1/reports/%s/runs" % record.id,
                  principal=people["ann"]).json_body()["items"]
    assert sorted(item["readable"] for item in listed) == [False, True]
    assert [set(item) == TOLD for item in listed if not item["readable"]] == [True]


def test_the_report_list_gives_only_when_the_last_run_was_and_how_it_ended(site):
    app, service, router, people = site
    record = service.create(_report([{"title": "Team b", "query": "team=b", "limit": 2}]),
                            actor=people["olga"])
    run = service.run_now(_as(app, people["olga"]), record.id, send=False)
    (listed,) = call(app, router, "GET", "/v1/reports",
                     principal=people["ann"]).json_body()["items"]
    assert (listed["last_run_id"], listed["last_status"]) == (run["id"], "succeeded")
    assert not [key for key in listed if key.startswith("last_")
                and key not in ("last_run_id", "last_status", "last_run_at")]


LAST_RUN_HOLDS = ("last_complete", "last_cut", "last_incomplete", "last_skipped")


def test_one_report_gives_a_narrower_reader_no_more_than_the_list_does(site):
    """`GET /v1/reports/{id}` is the same report as its row of the list. Before a report
    has run there is nothing to withhold, and the four fields are null for everyone."""
    app, service, router, people = site
    record = service.create(_report([{"title": "Team b", "query": "team=b", "limit": 2}]),
                            actor=people["olga"])
    path = "/v1/reports/%s" % record.id
    before = call(app, router, "GET", path, principal=people["ann"]).json_body()
    assert before["last_status"] is None
    assert [before[key] for key in LAST_RUN_HOLDS] == [None] * 4
    run = service.run_now(_as(app, people["olga"]), record.id, send=False)
    one = call(app, router, "GET", path, principal=people["ann"])
    assert one.status == 200
    one = one.json_body()
    assert (one["last_run_id"], one["last_status"]) == (run["id"], "succeeded")
    assert not [key for key in one if key.startswith("last_")
                and key not in ("last_run_id", "last_status", "last_run_at")]


def test_who_may_read_the_last_run_is_told_what_it_does_not_hold(site):
    """Olga made the run and Pat reads the same data. For them the report says that its
    last run kept fewer rows than its query returned: the status alone would give a run
    that was cut as a plain success."""
    app, service, router, people = site
    record = service.create(_report([{"title": "Team b", "query": "team=b", "limit": 2}]),
                            actor=people["olga"])
    run = service.run_now(_as(app, people["olga"]), record.id, send=False)
    assert run["status"] == "succeeded" and run["complete"] is False
    for name in ("olga", "pat"):
        (listed,) = call(app, router, "GET", "/v1/reports",
                         principal=people[name]).json_body()["items"]
        one = call(app, router, "GET", "/v1/reports/%s" % record.id,
                   principal=people[name]).json_body()
        for seen in (listed, one):
            assert (seen["last_status"], seen["last_complete"]) == ("succeeded", False)
            assert [seen[key] for key in LAST_RUN_HOLDS[1:]] == [1, 0, 0]


def test_the_last_run_of_a_private_dashboard_is_not_summed_up_for_others(site):
    """Pat reads the same data as Olga and may not see her dashboard: how many of its
    panels were cut is made from that dashboard."""
    app, service, router, people = site
    board = app.services["dashboards"].create(
        {"name": "Layoff plan", "visibility": "private", "panels": [
            {"title": "People on the layoff list", "query": "team=b | fields user.name",
             "chart": "table", "options": {"rows": 3}}]}, actor=people["olga"])
    record = service.create(_report([{"dashboard_id": board.id}]), actor=people["olga"])
    run = service.run_now(_as(app, people["olga"]), record.id, send=False)
    assert run["complete"] is False and len(run["cut"]) == 1
    (hers,) = call(app, router, "GET", "/v1/reports",
                   principal=people["olga"]).json_body()["items"]
    assert (hers["last_complete"], hers["last_cut"]) == (False, 1)
    (his,) = call(app, router, "GET", "/v1/reports",
                  principal=people["pat"]).json_body()["items"]
    assert (his["last_run_id"], his["last_status"]) == (run["id"], "succeeded")
    assert not [key for key in LAST_RUN_HOLDS if key in his]


def test_when_a_failed_run_is_made_again_is_told_to_who_may_read_the_run(site):
    """A scheduled run that failed names the next due time (`next_try`). It is a field
    of the record like the reason of the failure, and goes where that goes."""
    app, service, router, people = site
    record = service.create(_report([
        {"title": "Team b broken", "query": "team=b | stats count() by nothing | "
                                            "lookup no_such_table user.name"}]),
        actor=people["olga"])
    (run,) = service.tick(NOW + 2 * DAY)        # Wednesday 12:00: the 08:00 run is due
    assert (run["trigger"], run["status"]) == ("schedule", "failed")
    assert run["next_try"] == "2026-12-24T08:00:00Z"
    for name in ("olga", "pat"):
        seen = _both(app, router, record, run, people[name])
        assert seen["readable"] is True and seen["next_try"] == run["next_try"]
    seen = _both(app, router, record, run, people["ann"])
    assert seen["readable"] is False and set(seen) == TOLD
    assert "next_try" in seen["withheld"] and seen["withheld"] == WITHHELD
    assert "2026-12-24" not in str(seen)
