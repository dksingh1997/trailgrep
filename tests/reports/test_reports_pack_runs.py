"""A compliance pack in a report: each of its items is a part of the run.

The rule of a report holds for the items of a pack it includes. An item made from part
of the events, or one that could not be run, makes the run `failed`: the output is kept
and marked, and nothing is sent. An item over its limit is a part that was cut, and an
item the account may not read is a part that was left out; the run is sent, and says so.

Nothing here is built by hand. The server is the real one over the fake engine, with a
scan limit of three events where a test says so, and the pack is a file in a folder.
"""

import csv
import email
import io
import json
from email import policy

import pytest

from trailgrep.api import ApiError
from trailgrep.api.http import Request
from trailgrep.auth import Principal
from trailgrep.compliance.service import ComplianceService
from trailgrep.engine.fake import FakeEngine
from trailgrep.reports import summary
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import ReportService
from trailgrep.server.app import App
from test_reports_service import NOW, Wire

HEAD = """
id: demo
title: Demo
framework: Demo framework
version: 1
summary: A pack for tests.
controls:
"""
CONTROL = """
  - id: "%s"
    title: Logging stays on
    description: Someone would notice when logging is switched off.
    evidence:
"""
ITEMS = {
    "logging-off": """
      - id: logging-off
        title: Logging switched off
        type: query
        query: >-
          * | where ecs.event.action = "StopLogging"
          | stats count() as times by ecs.user.name
""",
    "signins": """
      - id: signins
        title: Sign-ins by user
        type: query
        query: >-
          * | where ecs.event.action = "ConsoleLogin"
          | stats count() as sign_ins by ecs.user.name
""",
    "signins-one": """
      - id: signins-one
        title: Sign-ins, one user at most
        type: query
        limit: 1
        query: >-
          * | where ecs.event.action = "ConsoleLogin"
          | stats count() as sign_ins by ecs.user.name | sort ecs.user.name
""",
    "counted": """
      - id: counted
        title: Events by user
        type: query
        query: '* | stats count() by ecs.user.name'
""",
    "first-two": """
      - id: first-two
        title: Users, two at most
        type: query
        limit: 2
        query: '* | stats count() by ecs.user.name | sort ecs.user.name'
""",
    "first-250": """
      - id: first-250
        title: Users, 250 at most
        type: query
        limit: 250
        query: '* | stats count() by ecs.user.name | sort ecs.user.name'
""",
    "nothing": """
      - id: nothing
        title: Nothing of this kind
        type: query
        query: 'ecs.event.action=NoSuchAction | stats count() by ecs.user.name'
""",
    "access": """
      - id: access
        title: Changes to access
        type: platform
        source: access_changes
""",
    "roles": """
      - id: roles
        title: Role assignments
        type: platform
        source: roles
""",
}
SCAN_NOTE = "Read the newest 3 of 7 matching events (the scan limit is 3)"
NEXT_DAY = NOW + 20 * 3600 + 30                       # the next day, 08:00:30


def pack_text(*controls):
    """A pack with one control for each list of item names."""
    out = [HEAD]
    for number, names in enumerate(controls):
        out.append(CONTROL % ("1.%d" % (number + 1)))
        out.extend(ITEMS[name] for name in names)
    return "".join(out)


def event(when, action, user):
    return {"_time": when, "_type": "aws:cloudtrail",
            "ecs": {"event": {"action": action, "outcome": "success"}, "user": {"name": user}}}


def events():
    """Six sign-ins by two users, and one older event that switches logging off."""
    rows = [event("2026-12-20T10:%02d:00.000Z" % minute, "ConsoleLogin",
                  "ana" if minute % 2 else "root") for minute in range(6)]
    return rows + [event("2026-12-19T09:00:00.000Z", "StopLogging", "ben")]


def audit(count):
    return [{"_time": "2026-12-20T%02d:%02d:%02d.000Z" % (n // 3600, n // 60 % 60, n % 60),
             "_type": "trailgrep:audit", "action": "user.create", "outcome": "success",
             "actor": {"name": "root"}, "target": {"kind": "users", "name": "user%d" % n}}
            for n in range(count)]


class Site(object):
    """The real app with the compliance and reports services, and one report of a pack."""

    def __init__(self, folder, text, scan, fmt, sections, owner_role, rows, changes):
        config = {"data_dir": str(folder / "data")}
        if scan is not None:
            config["query_max_scan"] = scan
        self.app = App(config, engine=FakeEngine(), clock=lambda: NOW,
                       env={"TRAILGREP_SECRET_KEY": "k" * 40}, service_modules=[],
                       route_modules=[], log=lambda message: None)
        self.app.engine.add("main", events() if rows is None else rows)
        self.app.engine.add("audit", audit(changes))
        packs = folder / "packs"
        packs.mkdir()
        (packs / "pack.demo.yaml").write_text(text, encoding="utf-8")
        self.app.services["compliance"] = ComplianceService(self.app, str(packs))
        self.wire = Wire()
        self.reports = ReportService(self.app, transport=self.wire, runs=RunLog())
        self.app.services["reports"] = self.reports
        self.app.store.create("sinks", {"name": "mail", "type": "email", "config": {
            "smtp_host": "smtp.example.com", "from": "trailgrep@example.com",
            "to": ["security@example.com"], "username": "mailer",
            "password": "not-a-real-one"}})
        self.owner = None
        if owner_role:
            user = self.app.auth.create_user("ana", roles=[owner_role])
            self.owner = Principal("user", user_id=user.id, username="ana")
        self.body = {"name": "Demo evidence", "schedule": "daily 08:00", "format": fmt,
                     "range": {"start": "-30d", "end": "now"},
                     "delivery": {"type": "email", "sink": "mail"},
                     "sections": sections or [{"title": "Demo", "pack": "demo"}]}
        self.record = self.reports.create(self.body, actor=self.owner)

    def caller(self):
        principal = self.owner or Principal.system()
        found = Request.build("POST", "/v1/reports/x/run", principal=principal)
        found.access = self.app.access.context(principal)
        return found

    def run(self, how):
        if how == "schedule":
            (run,) = self.reports.tick(NEXT_DAY)
            return run
        return self.reports.run_now(self.caller(), self.record.id)

    def files(self, run):
        return {entry["name"]: entry["data"].decode("utf-8")
                for entry in self.reports.log.files(run["id"])}

    def mail(self):
        (sent,) = self.wire.requests
        message = email.message_from_bytes(sent.body, policy=policy.default)
        return message.get_body(("plain",)).get_content(), sorted(
            part.get_filename() for part in message.iter_attachments())

    def fail(self, word, failure):
        """Make the queries that hold `word` fail."""
        plain = self.app.query

        def query(request, text, **rest):
            if word in text:
                raise failure
            return plain(request, text, **rest)
        self.app.query = query

    def close(self):
        self.reports.stop()
        self.app.close()


@pytest.fixture
def site(tmp_path):
    made = []

    def make(items, scan=None, fmt="html", sections=None, owner_role=None, rows=None,
             changes=4):
        folder = tmp_path / ("site%d" % len(made))
        folder.mkdir()
        if isinstance(items, str):
            text = items                                 # a pack written out in the test
        else:
            text = pack_text(*(items if isinstance(items[0], list) else [items]))
        made.append(Site(folder, text, scan, fmt, sections, owner_role, rows, changes))
        return made[-1]
    yield make
    for one in made:
        one.close()


def table(text):
    return list(csv.reader(io.StringIO(text)))


# -- an item made from part of the events ------------------------------------------------------

@pytest.mark.parametrize("how", ["manual", "schedule"])
def test_a_pack_item_from_part_of_the_events_fails_the_run_and_nothing_is_sent(site, how):
    there = site(["logging-off", "counted"], scan=3)
    run = there.run(how)
    assert run["trigger"] == how and run["status"] == "failed" and run["complete"] is False
    assert run["errors"] == 1 and there.wire.requests == [] and run["delivery"] is None
    (part,) = run["incomplete"]
    assert (part["id"], part["title"], part["code"]) == (
        "sec_01.1.1.logging-off", "Demo, 1.1, Logging switched off", "partial_result")
    assert part["message"].startswith("Partial: the query did not read every matching event.")
    assert "does not mean that nothing matches" in part["message"]
    assert SCAN_NOTE in part["message"]
    assert run["error"] == "Demo, 1.1, Logging switched off: " + part["message"]
    assert run["cut"] == [] and run["skipped"] == []
    (page,) = there.files(run).values()
    assert '<h4>Logging switched off<span class="state bad">Partial</span></h4>' in page
    assert "One part of this report does not cover every matching event" in page
    assert "of this report could not be run" not in page
    found = there.reports.runner.document(there.caller(), there.record.body, NOW)
    assert summary.headline(found["sections"][0]) == \
        "Demo: 2 evidence items, 1 with evidence, 1 partial"


def test_a_preview_of_a_pack_says_which_item_is_partial(site):
    there = site(["logging-off", "signins", "counted"], scan=3, fmt="csv")
    seen = there.reports.preview(there.caller(), there.body)
    assert seen["errors"] == 2 and seen["complete"] is False
    assert [part["id"] for part in seen["incomplete"]] == ["sec_01.1.1.logging-off",
                                                           "sec_01.1.1.signins"]
    assert seen["error"].startswith("Demo, 1.1, Logging switched off: Partial: ")
    files = {entry["name"]: table(entry["text"]) for entry in seen["files"]}
    assert {row[2]: row[5] for row in files["01-demo-evidence-index.csv"][1:]} == {
        "logging-off": "Partial", "signins": "Partial", "counted": "Collected"}
    # No rows were found in the part that was read: there is no file of rows, and the
    # file in its place says why that is not "nothing found".
    assert "02-demo-1-1-logging-off.csv" not in files
    (said,) = files["02-demo-1-1-logging-off-incomplete.csv"][1:]
    assert said[0] == "partial_result" and "does not mean that nothing matches" in said[1]
    assert files["03-demo-1-1-signins.csv"] == [["ecs.user.name", "sign_ins"],
                                                ["ana", "2"], ["root", "1"]]
    (said,) = files["04-demo-1-1-signins-incomplete.csv"][1:]
    assert said[0] == "partial_result" and "these rows are a lower bound" in said[1]
    assert sorted(files) == [
        "01-demo-evidence-index.csv", "02-demo-1-1-logging-off-incomplete.csv",
        "03-demo-1-1-signins.csv", "04-demo-1-1-signins-incomplete.csv",
        "05-demo-1-1-counted.csv"]


def test_an_item_that_several_controls_use_is_a_part_under_each_of_them(site):
    there = site([["logging-off", "counted"], ["logging-off"], ["logging-off", "nothing"]],
                 scan=3)
    run = there.run("manual")
    assert run["status"] == "failed" and run["errors"] == 3
    assert [(part["id"], part["title"]) for part in run["incomplete"]] == [
        ("sec_01.1.1.logging-off", "Demo, 1.1, Logging switched off"),
        ("sec_01.1.2.logging-off", "Demo, 1.2, Logging switched off"),
        ("sec_01.1.3.logging-off", "Demo, 1.3, Logging switched off")]
    assert run["error"].startswith("Demo, 1.1, Logging switched off: Partial: ")
    assert run["error"].endswith("(and 2 more)")
    # The run counts what the pack counts and the page marks.
    (page,) = there.files(run).values()
    assert page.count('<span class="state bad">Partial</span>') == 3
    assert "3 parts of this report do not cover every matching event" in page
    found = there.reports.runner.document(there.caller(), there.record.body, NOW)
    assert found["sections"][0]["evidence"]["summary"]["partial"] == 3


def test_two_items_with_one_id_under_two_controls_are_told_apart(site):
    text = HEAD + CONTROL % "1.1" + """
      - id: users
        title: Sign-ins by user
        type: query
        query: >-
          * | where ecs.event.action = "ConsoleLogin"
          | stats count() as sign_ins by ecs.user.name
""" + CONTROL % "1.2" + """
      - id: users
        title: Events by user
        type: query
        query: '* | stats count() by ecs.user.name'
"""
    there = site(text, scan=3)
    run = there.run("manual")
    assert run["status"] == "failed" and run["errors"] == 1
    assert [(part["id"], part["title"]) for part in run["incomplete"]] == [
        ("sec_01.1.1.users", "Demo, 1.1, Sign-ins by user")]


def test_a_pack_beside_a_query_names_the_item_and_keeps_the_rest(site):
    there = site(["counted", "signins"], scan=3, fmt="json", sections=[
        {"title": "All", "query": "* | count", "kind": "stat"},
        {"title": "Demo", "pack": "demo"}])
    run = there.run("schedule")
    assert run["status"] == "failed" and run["errors"] == 1
    assert run["error"].startswith("Demo, 1.1, Sign-ins by user: Partial: ")
    assert [part["id"] for part in run["incomplete"]] == ["sec_02.1.1.signins"]
    (text,) = there.files(run).values()
    found = json.loads(text)
    assert found["errors"] == 1 and found["incomplete"] == 1
    assert found["sections"][0]["blocks"][0]["data"]["value"] == 7
    assert found["sections"][1]["evidence"]["summary"]["partial"] == 1


def test_segments_left_out_of_a_read_fail_the_run_with_their_own_code(site):
    there = site(["logging-off", "counted"], fmt="csv")
    plain = there.app.query

    def query(request, text, **rest):
        result = plain(request, text, **rest)
        if "StopLogging" in text:
            result.meta.update(partial=True, unacknowledged=True, exact=False, more=True)
            result.meta["notes"] = ["Some segments have no receipt and were omitted."]
        return result
    there.app.query = query
    run = there.run("manual")
    assert run["status"] == "failed" and there.wire.requests == []
    assert [(part["id"], part["code"]) for part in run["incomplete"]] == [
        ("sec_01.1.1.logging-off", "unverified_publication")]
    assert "no receipt and were omitted" in run["error"]
    files = there.files(run)
    (said,) = table(files["03-demo-1-1-logging-off-incomplete.csv"])[1:]
    assert said[0] == "unverified_publication" and "no receipt and were omitted" in said[1]


# -- an item that could not be run -------------------------------------------------------------

@pytest.mark.parametrize("how", ["manual", "schedule"])
def test_a_pack_item_that_could_not_be_run_fails_the_run(site, how):
    there = site(["logging-off", "counted"])
    there.fail("StopLogging", ApiError(504, "search_timeout", "Search deadline exceeded."))
    run = there.run(how)
    assert run["status"] == "failed" and run["errors"] == 1 and run["complete"] is False
    assert run["error"] == \
        "Demo, 1.1, Logging switched off: Could not be run: Search deadline exceeded."
    assert run["incomplete"] == [] and there.wire.requests == [] and run["delivery"] is None
    (page,) = there.files(run).values()
    assert "One part of this report could not be run." in page
    assert '<span class="state bad">Could not be run</span>' in page
    assert "does not cover every matching event" not in page


def test_a_preview_names_the_item_that_could_not_be_run(site):
    there = site(["counted", "logging-off"])
    there.fail("StopLogging", ApiError(504, "search_timeout", "Search deadline exceeded."))
    seen = there.reports.preview(there.caller(), there.body)
    assert seen["errors"] == 1 and seen["complete"] is False and seen["incomplete"] == []
    assert seen["error"] == \
        "Demo, 1.1, Logging switched off: Could not be run: Search deadline exceeded."


def test_a_failed_item_and_a_partial_item_are_both_counted(site):
    there = site(["logging-off", "signins", "counted"], scan=3)
    there.fail("StopLogging", RuntimeError("the engine is away"))
    run = there.run("manual")
    assert run["status"] == "failed" and run["errors"] == 2
    assert run["error"] == ("Demo, 1.1, Logging switched off: Could not be run (RuntimeError). "
                            "The details are in the server log. (and 1 more)")
    assert [part["id"] for part in run["incomplete"]] == ["sec_01.1.1.signins"]
    (page,) = there.files(run).values()
    assert "One part of this report could not be run." in page
    assert "One part of this report does not cover every matching event" in page


def test_the_first_part_named_is_the_first_in_the_pack(site):
    there = site(["signins", "logging-off", "counted"], scan=3)
    there.fail("StopLogging", RuntimeError("the engine is away"))
    run = there.run("manual")
    assert run["errors"] == 2
    assert run["error"].startswith("Demo, 1.1, Sign-ins by user: Partial: ")
    assert run["error"].endswith("(and 1 more)")


# -- an item over its limit --------------------------------------------------------------------

@pytest.mark.parametrize("how", ["manual", "schedule"])
def test_a_pack_item_over_its_limit_is_a_cut_part_of_a_run_that_is_sent(site, how):
    there = site(["counted", "first-two"], fmt="csv")
    run = there.run(how)
    assert run["status"] == "delivered" and run["errors"] == 0 and run["incomplete"] == []
    assert run["cut"] == [{"id": "sec_01.1.1.first-two",
                           "title": "Demo, 1.1, Users, two at most",
                           "kept": 2, "of": 3, "at_least": False, "limit": 2}]
    assert run["complete"] is False and run["skipped"] == []
    text, attached = there.mail()
    assert "Not every row is in this report." in text
    assert "- Demo, 1.1, Users, two at most: 2 of 3 rows" in text
    assert attached == ["01-demo-evidence-index.csv", "02-demo-1-1-counted.csv",
                        "03-demo-1-1-first-two.csv",
                        "04-demo-1-1-first-two-rows-left-out.csv"]
    files = there.files(run)
    assert table(files["04-demo-1-1-first-two-rows-left-out.csv"]) == [
        ["rows_kept", "rows_returned", "rows_left_out"], ["2", "3", "1"]]
    assert len(table(files["03-demo-1-1-first-two.csv"])) == 1 + 2
    found = there.reports.runner.document(there.caller(), there.record.body, NOW)
    assert summary.headline(found["sections"][0]) == \
        "Demo: 2 evidence items, 2 with evidence, 1 with rows left out"


def test_a_preview_says_which_item_is_over_its_limit(site):
    there = site(["first-two", "counted"])
    seen = there.reports.preview(there.caller(), there.body)
    assert seen["errors"] == 0 and seen["error"] is None and seen["complete"] is False
    assert [(part["id"], part["kept"], part["of"]) for part in seen["cut"]] == [
        ("sec_01.1.1.first-two", 2, 3)]
    (page,) = [entry["text"] for entry in seen["files"]]
    assert "Showing 2 of 3 rows. This part keeps no more rows than its limit" in page
    assert "Only the first 2 rows are shown, of the 3 the query returned." in page


def test_an_item_over_its_limit_and_from_part_of_the_events_is_both(site):
    there = site(["signins-one", "counted"], scan=3, fmt="csv")
    run = there.run("manual")
    assert run["status"] == "failed" and there.wire.requests == []
    assert [part["id"] for part in run["incomplete"]] == ["sec_01.1.1.signins-one"]
    # Two users were found in the three events that were read; more may sign in.
    assert run["cut"] == [{"id": "sec_01.1.1.signins-one",
                           "title": "Demo, 1.1, Sign-ins, one user at most",
                           "kept": 1, "of": 2, "at_least": True, "limit": 1}]
    files = there.files(run)
    assert sorted(files) == [
        "01-demo-evidence-index.csv", "02-demo-1-1-signins-one.csv",
        "03-demo-1-1-signins-one-rows-left-out.csv",
        "04-demo-1-1-signins-one-incomplete.csv", "05-demo-1-1-counted.csv"]
    assert table(files["03-demo-1-1-signins-one-rows-left-out.csv"]) == [
        ["rows_kept", "rows_returned_at_least", "rows_left_out_at_least"], ["1", "2", "1"]]


def test_the_page_of_an_item_with_more_rows_than_it_prints_gives_the_true_numbers(site):
    rows = [event("2026-12-20T10:00:00.000Z", "ConsoleLogin", "user%03d" % n)
            for n in range(300)]
    there = site(["first-250"], rows=rows)
    run = there.run("manual")
    assert run["status"] == "delivered" and run["complete"] is False
    assert run["cut"] == [{"id": "sec_01.1.1.first-250", "title": "Demo, 1.1, Users, 250 at most",
                           "kept": 250, "of": 300, "at_least": False, "limit": 250}]
    (page,) = there.files(run).values()
    # The page prints 200 rows of the 250 the item keeps, and the query returned 300.
    assert "Showing 200 of 300 rows. The CSV and JSON formats hold the first 250." in page
    assert "hold every row the query returned" not in page
    assert "user199" in page and "user200" not in page
    assert "Only the first 250 rows are shown, of the 300 the query returned." in page


def test_an_item_within_its_limit_that_prints_fewer_rows_says_where_the_rest_are(site):
    rows = [event("2026-12-20T10:00:00.000Z", "ConsoleLogin", "user%03d" % n)
            for n in range(240)]
    there = site(["first-250"], rows=rows)
    run = there.run("manual")
    assert run["status"] == "delivered" and run["complete"] is True and run["cut"] == []
    (page,) = there.files(run).values()
    assert "Showing 200 of 240 rows. The CSV and JSON formats hold every row" in page


def test_a_platform_item_over_its_limit_is_a_cut_part(site):
    there = site(["access"], changes=1001, fmt="csv")
    run = there.run("schedule")
    assert run["status"] == "delivered" and run["errors"] == 0 and run["complete"] is False
    assert run["cut"] == [{"id": "sec_01.1.1.access", "title": "Demo, 1.1, Changes to access",
                           "kept": 1000, "of": 1001, "at_least": False, "limit": 1000}]
    files = there.files(run)
    assert table(files["03-demo-1-1-access-rows-left-out.csv"]) == [
        ["rows_kept", "rows_returned", "rows_left_out"], ["1000", "1001", "1"]]
    text, _ = there.mail()
    assert "- Demo, 1.1, Changes to access: 1,000 of 1,001 rows" in text


# -- an item the account may not read ----------------------------------------------------------

def test_an_item_the_account_may_not_read_is_a_part_that_was_left_out(site):
    there = site(["counted", "roles", "access"], owner_role="analyst")
    run = there.run("schedule")
    assert run["ran_as"] == "ana" and run["status"] == "delivered"
    assert run["errors"] == 0 and run["incomplete"] == [] and run["cut"] == []
    assert run["skipped"] == [
        {"id": "sec_01.1.1.roles", "title": "Demo, 1.1, Role assignments",
         "note": "Not collected: the account that built this report does not hold the "
                 "permission users:read."},
        {"id": "sec_01.1.1.access", "title": "Demo, 1.1, Changes to access",
         "note": "Not collected: the account that built this report does not hold the "
                 "permission audit:read."}]
    assert run["complete"] is False


def test_a_preview_lists_the_items_that_were_left_out(site):
    there = site(["counted", "roles"], owner_role="analyst")
    seen = there.reports.preview(there.caller(), there.body)
    assert seen["errors"] == 0 and seen["complete"] is False
    assert seen["skipped"] == [
        {"id": "sec_01.1.1.roles", "title": "Demo, 1.1, Role assignments",
         "note": "Not collected: the account that built this report does not hold the "
                 "permission users:read."}]


# -- a pack that is whole ----------------------------------------------------------------------

@pytest.mark.parametrize("how", ["manual", "schedule"])
def test_a_pack_whose_items_are_all_whole_is_a_complete_run(site, how):
    there = site(["logging-off", "signins", "counted", "nothing", "access"])
    run = there.run(how)
    assert run["status"] == "delivered" and run["complete"] is True
    assert run["errors"] == 0 and run["incomplete"] == [] and run["cut"] == []
    assert run["skipped"] == []
    text, _ = there.mail()
    assert "Not every row" not in text and "incomplete" not in text
    found = there.reports.runner.document(there.caller(), there.record.body, NOW)
    assert summary.headline(found["sections"][0]) == \
        "Demo: 5 evidence items, 4 with evidence, 1 with no data"


def test_the_same_pack_is_whole_at_a_scan_limit_no_item_reaches(site):
    there = site(["logging-off", "signins", "counted"], scan=7)
    run = there.run("manual")
    assert run["status"] == "delivered" and run["complete"] is True
    under = site(["logging-off", "signins", "counted"], scan=6)
    run = under.run("manual")
    assert run["status"] == "failed" and len(run["incomplete"]) == 2
