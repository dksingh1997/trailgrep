"""The summary a sink gets holds only what the account the run was made as may read.

A report delivered through a chat or webhook sink sends a few lines: one headline per
section. Those lines are worked out from the document of the run, which was built
through `app.query` inside the owner's data scope. No query is run again for the
summary. This file checks that on the real server app, whose `query` applies allowed
indexes, the restriction filter and masked fields; the engine is the fake one and
every message goes to the recording transport.
"""

import inspect
import json

import pytest

from trailgrep.auth import Principal
from trailgrep.reports import summary
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import ReportService
from test_reports_service import DAY, NOW, Wire, report

SECTIONS = [
    {"title": "Events", "query": "* | count", "kind": "stat"},
    {"title": "Per team", "query": "* | stats count() by team", "kind": "table"},
    {"title": "Latest rows", "query": "* | head 5", "kind": "table"},
]


@pytest.fixture
def scoped(tmp_path):
    # The real app, on purpose: when it cannot be built this test fails, it is not skipped.
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App
    from trailgrep.sinks import get_sink_type
    app = App({"data_dir": str(tmp_path), "public_url": "https://trailgrep.example.com"},
              engine=FakeEngine(), clock=lambda: NOW + DAY,
              env={"TRAILGREP_SECRET_KEY": "test-secret-key-for-reports-0003"},
              service_modules=[], route_modules=[], log=lambda message: None)
    rows = []
    for number in range(6):
        rows.append({"_time": "2026-12-22T07:%02d:00.000Z" % number,
                     "team": "a" if number % 2 == 0 else "b",
                     "user": {"name": "user%d" % number,
                              "email": "u%d@mail.example.org" % number}})
    app.engine.add("main", rows)
    app.engine.add("other", [{"_time": "2026-12-22T07:30:00.000Z", "team": "a",
                              "user": {"name": "zed", "email": "zed@mail.example.org"}}])
    app.store.create("roles", {"name": "team-a",
                               "permissions": ["query:run", "dashboards:read",
                                               "dashboards:write"],
                               "indexes": ["ma*"], "restriction_filter": "team=a",
                               "masked_fields": ["user.email"]})
    user = app.auth.create_user("ann", roles=["team-a"])
    ann = Principal("user", user_id=user.id, username="ann")
    config = dict(get_sink_type("webhook").example_config(),
                  url="https://hooks.example.com/reports")
    app.store.create("sinks", {"name": "chat", "type": "webhook", "config": config})
    wire = Wire()
    service = ReportService(app, transport=wire, runs=RunLog())
    try:
        yield app, service, ann, wire
    finally:
        service.stop()
        app.close()


def scheduled(app, service, owner, **changes):
    body = report(range={"start": "-24h", "end": "now"}, sections=SECTIONS,
                  delivery={"type": "sink", "sink_id": "chat"})
    body.update(changes)
    record = service.create(body, actor=owner)
    app.store.mutate("reports", record.id, lambda found: found.update(
        {"scheduled_from": "2026-12-21T00:00:00Z"}))      # saved today; make 08:00 count
    return record


def said(request):
    """(the whole message as text, the summary lines it carries)."""
    text = bytes(request.body).decode("utf-8")
    return text, json.loads(text)["trailgrep"]["text"].split("\n")


def test_the_summary_holds_only_what_the_owner_may_read(scoped):
    app, service, ann, wire = scoped
    scheduled(app, service, ann, name="Ann's")
    scheduled(app, service, Principal.system(), name="System's")
    ran = {run["report_name"]: run for run in service.tick()}
    assert [run["status"] for run in ran.values()] == ["delivered", "delivered"]
    by_name = {}
    for request in wire.requests:
        text, lines = said(request)
        by_name[json.loads(text)["name"]] = (text, lines)

    text, lines = by_name["Ann's"]
    # three of the seven events are hers to read: team a, in the index main
    assert "Events: 3" in lines and "Per team: 1 row" in lines
    assert "Latest rows: 3 rows" in lines and "Run as: ann" in lines
    # nothing of a masked field, of the other team or of the other index, anywhere in
    # what was sent: not in the summary, not in the fields beside it
    for hidden in ("mail.example.org", "u0@", "zed", "user1", "user3", "user5"):
        assert hidden not in text, hidden
    kept = service.download(ran["Ann's"]["report_id"], ran["Ann's"]["id"])[2].decode("utf-8")
    assert "mail.example.org" not in kept and "zed" not in kept

    # the same report made as the server itself counts everything: the scope is what
    # made the difference, not the report
    _text, full = by_name["System's"]
    assert "Events: 7" in full and "Per team: 2 rows" in full and "Run as: system" in full


def test_the_summary_is_built_from_the_run_and_asks_nothing_again(scoped):
    app, service, ann, wire = scoped
    scheduled(app, service, ann)
    asked = []
    plain = app.query

    def watched(request, text, *args, **kwargs):
        asked.append((request.principal.username, text))
        return plain(request, text, *args, **kwargs)

    app.query = watched
    at_send = []
    send = service.transport

    def sending(request):
        at_send.append(len(asked))
        return send(request)

    service.transport = sending
    run = service.tick()[0]
    assert run["status"] == "delivered" and run["delivery"]["output"] == "linked"
    # one query per section, each as the owner, all before the message left; none after
    assert asked == [("ann", section["query"]) for section in SECTIONS]
    assert at_send == [len(SECTIONS)] and len(asked) == len(SECTIONS)
    # and the code that writes the lines is given the document, not a way to ask again
    for function in (summary.message, summary.headline, summary.number):
        assert not {"app", "request", "store", "engine"} & set(
            inspect.signature(function).parameters), function.__name__
    assert "query" not in inspect.getsource(summary.links)


def test_a_section_that_names_a_masked_field_sends_nothing(scoped):
    app, service, ann, wire = scoped
    record = scheduled(app, service, ann, sections=[
        {"title": "By address", "query": "* | stats count() by user.email", "kind": "table"},
        {"title": "Events", "query": "* | count", "kind": "stat"}])
    run = service.tick()[0]
    assert run["status"] == "failed" and run["delivery"] is None
    assert "Your role hides the field user.email" in run["error"]
    assert wire.requests == []                       # a failed report is not delivered
    kept = service.download(record.id, run["id"])[2].decode("utf-8")
    assert "mail.example.org" not in kept


def test_a_headline_is_a_count_or_the_one_number_of_a_stat(scoped):
    """What a headline can hold at all: how many rows, panels or evidence items, the
    value of a single-number section, or the reason a part failed. A table's cells
    never reach it."""
    app, service, ann, _wire = scoped
    request = service._request(ann)
    body = dict(report(range={"start": "-24h", "end": "now"}), sections=[
        {"id": "s1", "title": "Names", "query": "* | fields user.name", "kind": "table",
         "limit": 100, "options": {}},
        {"id": "s2", "title": "One", "query": "* | head 1", "kind": "table", "limit": 100,
         "options": {}}])
    document = service.runner.document(request, body, NOW + DAY, ran_as="ann")
    assert [summary.headline(section) for section in document["sections"]] == [
        "Names: 3 rows", "One: 1 row"]
    table = document["sections"][1]["blocks"][0]["table"]
    assert "user.email" not in table["columns"]       # masked before the report saw it
