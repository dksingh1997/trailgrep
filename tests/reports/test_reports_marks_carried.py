"""What a part of a report says about itself is carried into every format.

The data of a part can say that it is less than the result: a number that counts the
events that were read (`at_least`), a table or a number that stands for more rows
(`total_rows`, `truncated`), a drawing that leaves groups out (`truncated`). A panel of
a dashboard says the same of itself. None of it may be dropped on the way into the
page, the CSV files, the JSON, the summary line and the run record, and what the page
says about a drawing must be true of that drawing.
"""

import csv
import io
import json

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll
from trailgrep.auth import Principal
from trailgrep.dashboards import runner as panels
from trailgrep.dashboards.service import create as dashboards
from trailgrep.query.result import Result, new_meta
from trailgrep.reports import model, render, summary
from trailgrep.reports.runner import Runner, cuts, failures, first_failure, unfinished
from test_reports_incomplete import caller, events, kept_files, make, mailed, report
from test_reports_service import NOW

WHERE = '* | where _type="okta:system"'
BARE = "This number counts the events that were read"
KEPT = "This number counts the events that were kept"
OLD_WORDS = "Only the largest groups are drawn."


def rows_of(text):
    return list(csv.reader(io.StringIO(text)))


def request():
    found = Request.build("POST", "/v1/reports/run")
    found.principal = Principal.system()
    found.access = AllowAll(found.principal)
    return found


def document(app, sections, fmt="html"):
    body = model.clean({"name": "Users", "schedule": "daily 12:00", "format": fmt,
                        "range": {"start": "-1h", "end": "now"}, "sections": sections})
    return Runner(app).document(request(), body, NOW, report_id="rep_1", ran_as="ana")


def board_of(app, *panel_list):
    app.services["dashboards"] = boards = dashboards(app)
    return [{"dashboard_id": boards.create({"name": "Users", "panels": list(panel_list)}).id}]


def files_of(found, fmt):
    return {item["name"]: item["data"].decode("utf-8") for item in render.render(found, fmt)}


# -- one number over events with a later stage ------------------------------------------------

@pytest.mark.parametrize("fmt", ["html", "csv", "json"])
def test_a_number_behind_a_stage_that_gives_no_count_is_not_given_bare(fmt):
    # Three events were read at the section's limit and the filter matched eight before
    # the stage. Asked for its count, the query gives the same events again and no
    # number, so nothing counted the events it returns.
    answer = Result(events=events(3), meta=dict(new_meta(), exact=True, more=True,
                                                matched=8, scanned=8))
    app, service, _, wire = make(answer=answer)
    record = service.create(mailed(app, [{"title": "Sign-ins", "kind": "stat", "query": WHERE,
                                          "limit": 3}], format=fmt))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["complete"] is False and run["errors"] == 1
    assert [(part["id"], part["code"]) for part in run["incomplete"]] == [
        ("sec_01", "lower_bound")]
    assert run["error"].startswith("Sign-ins: " + KEPT) and "returns more" in run["error"]
    assert wire.requests == [] and run["delivery"] is None
    files = kept_files(service, run)
    if fmt == "html":
        (page,) = files.values()
        assert "Incomplete: " + KEPT in page
        assert '<div class="stat-label">at least</div><div class="stat-value">3</div>' in page
    elif fmt == "csv":
        assert sorted(files) == ["01-sign-ins.csv", "02-sign-ins-rows-left-out.csv",
                                 "03-sign-ins-incomplete.csv"]
        notice = rows_of(files["03-sign-ins-incomplete.csv"])
        assert notice[1][0] == "lower_bound" and notice[1][1].startswith(KEPT)
    else:
        block = json.loads(next(iter(files.values())))["sections"][0]["blocks"][0]
        assert block["data"]["value"] == 3 and block["data"]["at_least"] is True
        assert block["incomplete"]["code"] == "lower_bound"
    found = service.runner.document(caller(app), record.body, NOW)
    assert summary.headline(found["sections"][0]) == (
        "Sign-ins: at least 3, incomplete (the query did not read every matching event)")


@pytest.mark.parametrize("query, returned", [
    (WHERE, 8), ("* | eval a=1", 8), ("* | dedup ecs.user.name", 8), ("* | head 5", 5)])
def test_through_the_engine_a_number_behind_a_stage_is_the_count_of_the_query(query, returned):
    """The section keeps three events. The number is what the query says when it is
    asked for its count, and a number that is counted carries no mark."""
    app, service, _, _ = make()
    record = service.create(report([{"title": "N", "kind": "stat", "query": query,
                                     "limit": 3}], format="json"))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "succeeded" and run["incomplete"] == [] and run["errors"] == 0
    block = json.loads(next(iter(kept_files(service, run).values())))["sections"][0][
        "blocks"][0]
    assert block["data"]["value"] == returned and "at_least" not in block["data"]
    assert block["cut"] == {"kept": 3, "of": returned, "at_least": False, "limit": 3,
                            "figure": False}
    assert [(part["kept"], part["of"]) for part in run["cut"]] == [(3, returned)]


@pytest.mark.parametrize("kind", ["stat", "table"])
def test_a_query_that_says_more_and_counts_what_was_kept_is_whole_and_unmarked(kind):
    """An engine may say that more match of a query whose stages let through exactly
    the events that were kept. Asked for its count, the query gives that number: the
    part is whole, the run is no failure, and no format is told of rows left out."""
    app, service, _, _ = make()
    plain, asked = app.query, []

    def query(req, text, **options):
        asked.append(text)
        found = plain(req, text, **options)
        if not text.endswith("| count"):
            found.meta["more"] = True                   # as an engine that cannot tell
        return found

    app.query = query
    record = service.create(report([{"title": "N", "kind": kind, "query": "* | head 8",
                                     "limit": 8}], format="json"))
    run = service.run_now(caller(app), record.id)
    assert asked == ["* | head 8", "* | head 8 | count"]
    assert run["status"] == "succeeded" and run["complete"] is True
    assert run["cut"] == [] and run["incomplete"] == []
    block = json.loads(next(iter(kept_files(service, run).values())))["sections"][0][
        "blocks"][0]
    assert block["cut"] is None and block["incomplete"] is None
    assert "at_least" not in block["data"] and not block["data"].get("truncated")
    assert block["meta"]["more"] is False
    if kind == "stat":
        assert block["data"]["value"] == 8
    else:
        assert block["data"]["total_rows"] == 8 and len(block["data"]["rows"]) == 8
    found = service.runner.document(caller(app), record.body, NOW)
    assert summary.headline(found["sections"][0]) == ("N: 8" if kind == "stat"
                                                      else "N: 8 rows")


@pytest.mark.parametrize("limit", [8, 100])
def test_a_number_over_every_event_of_a_query_with_a_stage_is_whole(limit):
    app, service, _, _ = make()
    record = service.create(report([{"title": "N", "kind": "stat", "query": WHERE,
                                     "limit": limit}], format="json"))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "succeeded" and run["complete"] is True and run["cut"] == []
    block = json.loads(next(iter(kept_files(service, run).values())))["sections"][0][
        "blocks"][0]
    assert block["data"]["value"] == 8 and "at_least" not in block["data"]


# -- a number that is the first row of several ------------------------------------------------

BY_USER = "* | stats count() by ecs.user.name | sort ecs.user.name"


@pytest.mark.parametrize("limit, kept, line", [
    (100, 8, "First user: 1 (the first of 8 rows)"),
    (3, 3, "First user: 1 (the first row, 3 of 8 rows kept)")])
def test_a_number_that_is_the_first_row_of_several_says_of_how_many(limit, kept, line):
    app, service, _, _ = make()
    found = document(app, [{"title": "First user", "kind": "stat", "query": BY_USER,
                            "limit": limit}])
    block = found["sections"][0]["blocks"][0]
    # How many rows the query returned, not how many the section kept.
    assert block["data"]["value"] == 1 and block["data"]["total_rows"] == 8
    assert len(block["table"]["rows"]) == kept
    page = files_of(found, "html").popitem()[1]
    assert "This number is from the first of the 8 rows the query returned." in page
    assert summary.headline(found["sections"][0]) == line
    assert failures(found["sections"]) == 0
    assert [(part["kept"], part["of"]) for part in cuts(found["sections"])] == (
        [(3, 8)] if limit == 3 else [])


def test_a_panel_that_shows_the_first_row_of_several_is_a_part_that_keeps_one_row():
    app, _, _, _ = make()
    found = document(app, board_of(app, {"title": "First user", "chart": "stat",
                                         "query": BY_USER}))
    block = found["sections"][0]["blocks"][0]
    assert block["data"]["total_rows"] == 8 and block["table"]["rows"] == [[1]]
    assert block["cut"] == {"kept": 1, "of": 8, "at_least": False, "limit": None,
                            "figure": False}
    assert [(part["kept"], part["of"]) for part in cuts(found["sections"])] == [(1, 8)]
    page = files_of(found, "html").popitem()[1]
    assert "This number is from the first of the 8 rows the query returned." in page
    files = files_of(found, "csv")
    assert sorted(files) == ["01-first-user.csv", "02-first-user-rows-left-out.csv"]
    assert rows_of(files["02-first-user-rows-left-out.csv"]) == [
        ["rows_kept", "rows_returned", "rows_left_out"], ["1", "8", "7"]]
    assert summary.headline(found["sections"][0]) == "Users: 1 panel, 1 of 8 rows"


# -- what a panel of a dashboard says of itself -------------------------------------------------

def test_a_lower_bound_on_the_rows_of_a_panel_stays_a_lower_bound(monkeypatch):
    monkeypatch.setattr(panels, "PANEL_ROWS", 5)       # a panel reads five events
    app, _, _, _ = make()
    found = document(app, board_of(app, {"title": "Events", "chart": "table", "query": WHERE,
                                         "options": {"rows": 3}}))
    block = found["sections"][0]["blocks"][0]
    # The panel read five events of a query nothing counted, and shows three.
    assert block["data"]["at_least"] is True and block["data"]["total_rows"] == 5
    assert block["cut"] == {"kept": 3, "of": 5, "at_least": True, "limit": None,
                            "figure": True}
    assert block["table"]["at_least"] is True
    assert "Showing 3 of at least 5 rows." in files_of(found, "html").popitem()[1]
    assert rows_of(files_of(found, "csv")["02-events-rows-left-out.csv"]) == [
        ["rows_kept", "rows_returned_at_least", "rows_left_out_at_least"], ["3", "5", "2"]]
    assert summary.headline(found["sections"][0]) == "Users: 1 panel, 3 of at least 5 rows"


def test_a_panel_of_exactly_as_many_events_as_it_reads_is_not_said_to_have_more(monkeypatch):
    monkeypatch.setattr(panels, "PANEL_ROWS", 8)
    app, _, _, _ = make()
    found = document(app, board_of(app, {"title": "Events", "chart": "table", "query": WHERE,
                                         "options": {"rows": 3}}))
    block = found["sections"][0]["blocks"][0]
    assert block["cut"] == {"kept": 3, "of": 8, "at_least": False, "limit": None,
                            "figure": True}


def test_a_number_of_a_panel_that_is_a_lower_bound_fails_the_report(monkeypatch):
    monkeypatch.setattr(panels, "PANEL_ROWS", 5)
    app, _, _, _ = make()
    plain = app.query

    def query(req, text, **options):
        if text.endswith("| count"):                    # the count comes back as events
            return Result(events=[], meta=new_meta())
        return plain(req, text, **options)

    app.query = query
    found = document(app, board_of(app, {"title": "Sign-ins", "chart": "stat",
                                         "query": WHERE}))
    block = found["sections"][0]["blocks"][0]
    assert block["data"]["value"] == 5 and block["data"]["at_least"] is True
    assert block["incomplete"]["code"] == "lower_bound"
    assert failures(found["sections"]) == 1
    assert [part["code"] for part in unfinished(found["sections"])] == ["lower_bound"]
    assert first_failure(found)["code"] == "lower_bound"
    page = files_of(found, "html").popitem()[1]
    assert "Incomplete: " + BARE in page and '<div class="stat-label">at least</div>' in page
    files = files_of(found, "csv")
    assert sorted(files) == ["01-sign-ins.csv", "02-sign-ins-incomplete.csv"]
    assert rows_of(files["02-sign-ins-incomplete.csv"])[1][0] == "lower_bound"


# -- what the page says about a drawing that leaves groups out ----------------------------------

BY_TWO = "* | stats count() by ecs.user.name, _type"


def test_a_heatmap_cut_on_its_columns_is_not_said_to_draw_the_largest():
    app, _, _, _ = make()
    found = document(app, [{"title": "Heat", "kind": "heatmap", "query": BY_TWO,
                            "options": {"limit": 2}}])
    data = found["sections"][0]["blocks"][0]["data"]
    # The first two of eight columns in the order of the query, not the largest two.
    assert data["kind"] == "heatmap" and data["truncated"] is True and len(data["x"]) == 2
    page = files_of(found, "html").popitem()[1]
    assert OLD_WORDS not in page
    assert ("Not all of the result is drawn. A heatmap keeps the first columns the query "
            "returned and the rows with the largest totals.") in page


def test_a_panel_heatmap_cut_on_its_columns_says_the_same():
    app, _, _, _ = make()
    found = document(app, board_of(app, {"title": "Heat", "chart": "heatmap", "query": BY_TWO,
                                         "options": {"limit": 2}}))
    block = found["sections"][0]["blocks"][0]
    assert block["data"]["truncated"] is True and block["cut"]["at_least"] is True
    page = files_of(found, "html").popitem()[1]
    assert OLD_WORDS not in page and "A heatmap keeps the first columns" in page


def test_bars_over_names_are_said_to_be_the_first_groups_of_the_query():
    app, _, _, _ = make()
    found = document(app, [{"title": "Bars", "kind": "bar",
                            "query": "* | stats count() by ecs.user.name"}])
    data = found["sections"][0]["blocks"][0]["data"]
    assert data["truncated"] is True and len(data["categories"]) == 7       # of eight
    page = files_of(found, "html").popitem()[1]
    assert OLD_WORDS not in page
    assert ("Not all of the result is drawn. A chart over names keeps the first groups the "
            "query returned, so sort the query to choose them.") in page


def test_a_drawing_that_holds_every_group_says_nothing():
    app, _, _, _ = make(count=4)
    found = document(app, [{"title": "Bars", "kind": "bar",
                            "query": "* | stats count() by ecs.user.name"},
                           {"title": "Heat", "kind": "heatmap", "query": BY_TWO}])
    page = files_of(found, "html").popitem()[1]
    assert "Not all of the result is drawn" not in page and OLD_WORDS not in page


# -- two shapes that were reported, and hold ----------------------------------------------------

def test_the_csv_of_a_table_panel_that_shows_100_of_250_rows_says_so():
    app, _, _, _ = make(count=250)
    found = document(app, board_of(app, {"title": "By user", "chart": "table",
                                         "query": BY_USER}), "csv")
    block = found["sections"][0]["blocks"][0]
    assert block["data"]["truncated"] is True and block["data"]["total_rows"] == 250
    assert block["table"]["truncated"] is True and block["table"]["total_rows"] == 250
    files = files_of(found, "csv")
    assert sorted(files) == ["01-by-user.csv", "02-by-user-rows-left-out.csv"]
    assert len(rows_of(files["01-by-user.csv"])) == 1 + 100
    assert rows_of(files["02-by-user-rows-left-out.csv"]) == [
        ["rows_kept", "rows_returned", "rows_left_out"], ["100", "250", "150"]]


def test_a_figure_read_up_to_the_scan_limit_is_marked_in_the_csv_and_the_summary():
    app, _, _, _ = make(count=250, scan=100)
    found = document(app, [{"title": "Events", "kind": "stat", "query":
                            "* | eval name=lower(ecs.user.name) | stats count() as events"}],
                     "csv")
    section = found["sections"][0]
    block = section["blocks"][0]
    assert block["meta"]["partial"] is True and block["data"]["value"] == 100   # of 250
    assert "Incomplete: The result does not cover every matching event" in files_of(
        found, "html").popitem()[1]
    files = files_of(found, "csv")
    assert sorted(files) == ["01-events.csv", "02-events-incomplete.csv"]
    notice = rows_of(files["02-events-incomplete.csv"])
    assert notice[1][0] == "partial_result" and "the scan limit is 100" in notice[1][1]
    assert summary.headline(section) == (
        "Events: 100, incomplete (the query did not read every matching event)")
    assert failures(found["sections"]) == 1
