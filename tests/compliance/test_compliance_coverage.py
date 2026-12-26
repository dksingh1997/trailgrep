"""No events is not no logs: every query item says whether a source it reads is connected.

The connections are read from the store through the app, as the account that builds the
report, and only when that account holds `connections:read`.
"""

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import compliance as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.compliance import packs, render
from trailgrep.compliance.evidence import build, connected_sources, coverage
from trailgrep.compliance.service import ComplianceService
from test_compliance_evidence import END, NOW, START, item, request
from test_compliance_packs import FOLDER

DAY = 86400
AWS_ONLY = {"id": "trail", "sources": ["aws:cloudtrail"]}
SIGN_INS = {"id": "signins", "sources": ["aws:cloudtrail", "okta:system", "entra:signin"]}
ANY = {"id": "all", "sources": []}


def app_with(*connections):
    """An app with no events and these connections: (name, source type, status, age in
    days before NOW)."""
    app = FakeApp(now=lambda: NOW)
    store = app.store
    plain = store.clock
    for name, kind, status, age in connections:
        store.clock = lambda age=age: NOW - age * DAY
        store.create("connections", {"name": name, "method": "s3", "source_type": kind,
                                     "status": status})
    store.clock = plain
    return app


def soc2(app, who=None):
    return build(app, request(app, who), packs.get_pack("soc2", FOLDER), START, END)


def test_what_is_connected_is_read_from_the_stored_connections():
    app = app_with(("prod", "aws:cloudtrail", "active", 300),
                   ("dev", "aws:cloudtrail", "paused", 90),
                   ("okta", "okta:system", "paused", 10))
    found = connected_sources(app, request(app))
    assert sorted(found) == ["aws:cloudtrail", "okta:system"]
    assert found["aws:cloudtrail"]["connections"] == 2 and found["aws:cloudtrail"]["active"] == 1
    assert found["aws:cloudtrail"]["since"].startswith("2026-02-24")      # the oldest one
    assert found["okta:system"] == {"connections": 1, "active": 0,
                                    "since": found["okta:system"]["since"]}
    assert connected_sources(app_with(), request(app_with())) == {}


def test_no_source_connected_is_said_in_those_words():
    app = app_with()
    evidence = soc2(app)
    root = item(evidence, "CC6.1", "root-account-use")
    assert root["status"] == "empty" and root["coverage"] == "not_connected"
    assert root["note"] == (
        "No AWS CloudTrail source is connected, so there are no logs it could have found "
        "events in. This says nothing about whether the activity happened.")
    assert root["sources"] == [{"type": "aws:cloudtrail", "title": "AWS CloudTrail",
                                "connected": False, "connections": 0, "active": 0,
                                "since": None}]
    several = item(evidence, "CC6.1", "admin-console-signins")
    assert several["note"].startswith(
        "None of the sources this item reads is connected (AWS CloudTrail and Okta System "
        "Log), so there are no logs")
    everything = item(evidence, "CC7.2", "events-by-source")
    assert everything["coverage"] == "unspecified" and everything["sources"] == []
    assert everything["note"].startswith("No log source is connected at all")
    empty = [found for control in evidence["controls"] for found in control["items"]
             if found["type"] == "query"]
    assert {found["status"] for found in empty} == {"empty"}
    assert evidence["summary"]["no_source"] == len(empty) - 1    # all but events-by-source
    assert evidence["summary"]["empty"] >= evidence["summary"]["no_source"]


def test_connected_with_no_matching_events_is_said_in_those_words():
    app = app_with(("prod-trail", "aws:cloudtrail", "active", 300),
                   ("org-trail", "aws:cloudtrail", "active", 200))
    evidence = soc2(app)
    root = item(evidence, "CC6.1", "root-account-use")
    assert root["status"] == "empty" and root["coverage"] == "connected"
    assert root["note"] == (
        "Connected, no matching events. AWS CloudTrail is connected (2 connections). No "
        "matching events were found for the period in the logs this account may read.")
    assert root["sources"][0]["connected"] is True and root["sources"][0]["connections"] == 2
    everything = item(evidence, "CC7.2", "events-by-source")
    assert everything["note"] == (
        "Connected, no matching events. This item reads every source, and 2 connections of "
        "1 source type exist. No matching events were found for the period in the logs "
        "this account may read.")
    assert evidence["summary"]["no_source"] == 0
    # a connection name is not part of the evidence: only the source type and a count
    assert "prod-trail" not in render.to_json(evidence).decode("utf-8")


def test_some_connected_names_both_sides():
    known = coverage(SIGN_INS, {"okta:system": {"connections": 1, "active": 1,
                                                "since": "2026-01-01T00:00:00.000Z"}}, START)
    assert known["coverage"] == "partly_connected"
    assert [(entry["type"], entry["connected"]) for entry in known["sources"]] == [
        ("aws:cloudtrail", False), ("okta:system", True), ("entra:signin", False)]
    assert known["empty_note"] == (
        "Connected, no matching events. Okta System Log is connected (1 connection). No "
        "matching events were found for the period in the logs this account may read. Not "
        "connected: AWS CloudTrail and Microsoft Entra ID sign-in logs; activity there would "
        "not appear here.")
    assert known["gap_note"] == ("Not connected: AWS CloudTrail and Microsoft Entra ID "
                                 "sign-in logs; activity there would not appear here.")


@pytest.mark.parametrize("have, words", [
    ({"connections": 1, "active": 0, "since": "2026-01-01T00:00:00.000Z"},
     "AWS CloudTrail is connected (1 connection, paused)."),
    ({"connections": 3, "active": 2, "since": "2026-01-01T00:00:00.000Z"},
     "AWS CloudTrail is connected (3 connections, 1 of them paused)."),
    ({"connections": 1, "active": 1, "since": "2026-12-10T08:00:00.000Z"},
     "AWS CloudTrail is connected (1 connection); its oldest connection was created on "
     "2026-12-10, after this period began, so its logs may not cover the whole period."),
])
def test_paused_and_recent_connections_are_said(have, words):
    known = coverage(AWS_ONLY, {"aws:cloudtrail": have}, START)
    assert known["coverage"] == "connected" and words in known["empty_note"]
    assert known["empty_note"].startswith("Connected, no matching events. ")


def test_an_item_with_rows_still_names_the_sources_it_could_not_see():
    from test_compliance_evidence import make
    app = make()                                  # CloudTrail connected, Okta events but no
    evidence = soc2(app)                          # Okta connection
    signins = item(evidence, "CC6.1", "admin-console-signins")
    assert signins["status"] == "collected" and signins["coverage"] == "partly_connected"
    assert signins["note"] == ("Not connected: Okta System Log; activity there would not "
                               "appear here.")
    root = item(evidence, "CC6.1", "root-account-use")
    assert root["status"] == "collected" and root["coverage"] == "connected"
    assert root["note"] == ""
    assert item(evidence, "CC6.1", "role-definitions")["coverage"] is None    # platform item


def test_an_account_that_may_not_read_connections_is_told_it_was_not_checked():
    app = app_with(("prod", "aws:cloudtrail", "active", 300))
    app.store.create("roles", {"name": "auditor", "indexes": ["*"],
                               "permissions": ["dashboards:read", "query:run"]})
    user = app.auth.create_user("odile", roles=["auditor"])
    odile = Principal("user", user_id=user.id, username="odile")
    assert isinstance(connected_sources(app, request(app, odile)), str)
    evidence = soc2(app, odile)
    root = item(evidence, "CC6.1", "root-account-use")
    assert root["status"] == "empty" and root["coverage"] == "not_checked"
    assert root["note"] == (
        "No matching events were found in the logs this account may read. Whether a source "
        "for this item is connected was not checked: the account that built this report "
        "does not hold the permission connections:read. The activity may not have "
        "happened, or its source may not be connected.")
    assert root["sources"] == [{"type": "aws:cloudtrail", "title": "AWS CloudTrail",
                                "connected": None, "connections": None, "active": None,
                                "since": None}]
    assert evidence["summary"]["no_source"] == 0          # nothing is claimed either way
    reader = app.auth.create_user("rita2", roles=["reader"])
    rita = Principal("user", user_id=reader.id, username="rita2")
    assert item(soc2(app, rita), "CC6.1", "root-account-use")["coverage"] == "connected"


def test_connections_that_cannot_be_read_are_not_guessed_at():
    app = app_with()
    plain = app.store.list_all

    def broken(kind, *args, **options):
        if kind == "connections":
            raise RuntimeError("database is locked")
        return plain(kind, *args, **options)
    app.store.list_all = broken
    evidence = soc2(app)
    root = item(evidence, "CC6.1", "root-account-use")
    assert root["coverage"] == "not_checked"
    assert "was not checked: the list of connections could not be read" in root["note"]
    assert any("the connections could not be read" in line for line in app.logs)


def test_the_page_the_index_and_the_api_all_carry_it():
    app = app_with(("okta", "okta:system", "active", 300))
    evidence = soc2(app)
    page = render.page(evidence).decode("utf-8")
    assert page.count('<span class="state bad">Source not connected</span>') == \
        evidence["summary"]["no_source"] > 0
    assert "No AWS CloudTrail source is connected, so there are no logs" in page
    assert "Connected, no matching events. Okta System Log is connected (1 connection)." in page
    assert "(%d of them because no source for them is connected)" \
        % evidence["summary"]["no_source"] in page
    title, columns, rows = render.tables(evidence)[0]
    by_item = {row[2]: row for row in rows}
    assert columns[7] == "sources"
    assert by_item["root-account-use"][5:8] == ["No rows", 0, "not_connected"]
    assert by_item["admin-console-signins"][7] == "partly_connected"
    assert by_item["role-definitions"][7] == ""
    router = Router()
    routes.register(router)
    app.services["compliance"] = ComplianceService(app, FOLDER)
    sent = call(app, router, "GET", "/v1/compliance/packs/soc2/evidence?controls=CC6.1")
    found = item(sent.json_body(), "CC6.1", "root-account-use")
    assert found["coverage"] == "not_connected" and found["sources"][0]["connected"] is False
    shown = call(app, router, "GET", "/v1/compliance/packs/soc2").json_body()
    listed = {entry["id"]: entry["sources"] for control in shown["controls"]
              for entry in control["evidence"]}
    assert listed["root-account-use"] == ["aws:cloudtrail"]
    assert listed["events-by-source"] == [] and listed["role-definitions"] == []


def test_every_shipped_query_item_names_its_sources_but_the_two_that_read_every_source():
    from trailgrep.sources import get_source
    unnamed = set()
    for pack in packs.load_packs(FOLDER).values():
        for control in pack["controls"]:
            for found in control["evidence"]:
                if found["type"] != "query":
                    assert found["sources"] == []
                elif not found["sources"]:
                    unnamed.add(found["id"])
                else:
                    assert all(get_source(kind) is not None for kind in found["sources"])
    # Both count every source on purpose: what arrived, and what its records hold (AU-3).
    assert unnamed == {"events-by-source", "record-content"}
    assert ANY["sources"] == []
