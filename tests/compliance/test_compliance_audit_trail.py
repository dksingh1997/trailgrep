"""The audit trail evidence (`rule_changes`, `access_changes`) says what it does not hold.

Both tables read the `_audit` index. A change whose audit event still waited to be
indexed was missing from its table without a word, as it was from a search of the audit
log itself, and so were the changes that a search did not reach before it stopped at its
scan limit. A table that is cut at its row limit said so before, and still does.

The two are told apart. `truncated` says that the item's row limit cut the table, and
`total_rows` how many rows there were. A table that lacks rows for another reason is in
the state `partial`, with rows or without, like every other result that was made from
part of what belongs in it.
"""

import pytest
from test_compliance_evidence import END, NOW, START, item, request
from test_compliance_packs import FOLDER

from trailgrep.api.testing import FakeApp
from trailgrep.compliance import packs, platform, render
from trailgrep.compliance.evidence import build

ACTOR = {"id": "usr_probe", "name": "probe", "type": "user"}
PLAIN = "From the product's audit trail (the _audit index)."
LACKS = ("Partial: this table does not hold every row that belongs in it, so its rows are "
         "a lower bound and some may be missing. ")
LACKS_ALL = ("Partial: this table does not hold every row that belongs in it. It has no "
             "rows, which does not mean that there are none. ")
WAIT = " Changes whose audit events still wait to be indexed are not in this table: %d."


def trail_app():
    """An app whose queries read `_audit` from the engine's `audit` index, as the
    server's do: the fake app runs a query on the engine as it is written."""
    app = FakeApp(now=lambda: NOW)
    plain = app.query
    app.query = lambda req, text, **options: plain(
        req, text.replace("_index=_audit ", "_index=audit "), **options)
    return app


def change(number, action="rule.update"):
    """An audit event as the index holds it, `number` seconds into a day of the period."""
    when = "2026-12-20T%02d:%02d:%02d.000Z" % (number // 3600, number // 60 % 60, number % 60)
    return {"_time": when, "event_id": "aud_%05d" % number, "action": action,
            "outcome": "success", "actor": {"id": "usr_probe", "name": "probe"},
            "target": {"kind": "rule", "id": "rule-%05d" % number, "name": "Rule %d" % number},
            "changed": ["severity"]}


def waits(app, *actions, **when):
    """Audit events that wait in the outbox: an hour before the period ends, or `at`."""
    app.store.clock = lambda: when.get("at", NOW - 3600)
    with app.store.transaction() as conn:
        for action in actions:
            app.store._audit_event(conn, dict(ACTOR), action, None, "success")


def collected(app, controls=("CC7.1", "CC6.3"), start=START, end=END):
    return build(app, request(app), packs.get_pack("soc2", FOLDER), start, end,
                 controls=list(controls))


def rule_changes(app, start=START, end=END):
    return item(collected(app, ["CC7.1"], start, end), "CC7.1", "rule-changes")


@pytest.mark.parametrize("count, cut", ((1, False), (999, False), (1000, False),
                                        (1001, True), (1500, True)))
def test_a_table_of_changes_that_was_cut_says_so(count, cut):
    app = trail_app()
    app.engine.add("audit", [change(number) for number in range(count)])
    found = rule_changes(app)
    assert found["status"] == "collected" and len(found["rows"]) == min(count, 1000)
    assert found["truncated"] is cut and found["total_rows"] == count
    said = " Only the first 1000 rows are shown, of the %s there are." % format(count, ",")
    assert found["note"] == (PLAIN + said if cut else PLAIN)
    # The table starts with the oldest change of the period.
    assert found["rows"][0][3] == "rule-00000"


def test_changes_that_still_wait_to_be_indexed_are_counted_next_to_the_table():
    app = trail_app()
    app.engine.add("audit", [change(1), change(2, "user.create")])
    waits(app, "rule.update", "rule_pack.install", "user.create", "query.run")
    evidence = collected(app)
    rules = item(evidence, "CC7.1", "rule-changes")
    assert len(rules["rows"]) == 1 and rules["status"] == "partial"
    # The row limit cut nothing: the table lacks rows for another reason.
    assert rules["truncated"] is False and rules["total_rows"] == 1
    assert rules["note"] == LACKS + PLAIN + WAIT % 2
    access = item(evidence, "CC6.3", "access-changes")
    assert len(access["rows"]) == 1 and access["status"] == "partial"
    assert access["note"] == LACKS + PLAIN + WAIT % 1
    assert evidence["summary"]["partial"] == 2 and evidence["summary"]["collected"] == 0
    # The report a person reads says it too, also for a table with no row.
    assert render.page(evidence).decode("utf-8").count("still wait to be indexed") == 2
    empty = trail_app()
    empty.engine.add("audit", [change(2, "user.create")])
    waits(empty, "rule.delete")
    alone = rule_changes(empty)
    # A table with no row that lacks a change is not a table that found nothing.
    assert alone["status"] == "partial" and alone["rows"] == []
    assert alone["truncated"] is False and alone["note"] == LACKS_ALL + PLAIN + WAIT % 1
    page = render.page(collected(empty, ["CC7.1"])).decode("utf-8")
    assert "are not in this table: 1." in page and "does not mean that there are none" in page


def test_a_waiting_event_of_another_kind_or_another_time_leaves_the_table_whole():
    app = trail_app()
    app.engine.add("audit", [change(1)])
    waits(app, "query.run", "user.create", "ruler.update")
    whole = rule_changes(app)
    assert whole["status"] == "collected" and whole["note"] == PLAIN
    # A rule change that waits is counted in a period that holds its time, to the last
    # second of it, and in no other.
    waits(app, "rule.delete")
    assert rule_changes(app)["status"] == "partial"
    assert rule_changes(app, START, END - 7200)["status"] == "collected"
    assert rule_changes(app, END - 1800, END)["status"] == "empty"
    late = trail_app()
    late.engine.add("audit", [change(1)])
    waits(late, "rule.delete", at=END + 0.5)
    assert rule_changes(late)["status"] == "partial"
    waits(late, "rule.delete", at=END + 1.5)
    assert rule_changes(late)["note"].endswith("are not in this table: 1.")
    # No such table is given as cut at its row limit.
    assert rule_changes(app)["truncated"] is False and rule_changes(late)["truncated"] is False


def test_more_waiting_events_than_a_table_looks_at_are_said_to_be_more(monkeypatch):
    monkeypatch.setattr(platform, "WAITING_LOOK", 3, raising=False)
    app = trail_app()
    app.engine.add("audit", [change(1)])
    waits(app, "query.run", "query.run", "query.run")
    assert rule_changes(app)["status"] == "collected"
    waits(app, "query.run")
    found = rule_changes(app)
    assert found["status"] == "partial" and found["truncated"] is False
    assert found["note"] == (LACKS + PLAIN + " More audit events wait to be indexed than "
                             "were looked at (3), so further changes may be missing.")


def test_a_search_of_the_audit_trail_that_stopped_early_says_so():
    app = trail_app()
    app.engine.add("audit", [change(1)])
    plain = app.query

    def query(req, text, **options):
        result = plain(req, text, **options)
        result.meta = dict(getattr(result, "meta", None) or {}, partial=True)
        return result

    app.query = query
    found = rule_changes(app)
    assert len(found["rows"]) == 1 and found["status"] == "partial"
    assert found["truncated"] is False and found["meta"]["partial"] is True
    assert found["note"].startswith("Partial: the query did not read every matching event")
    assert "stopped at its scan limit" in found["note"]


def test_a_table_that_lacks_changes_and_was_cut_says_both():
    app = trail_app()
    app.engine.add("audit", [change(number) for number in range(1200)])
    waits(app, "rule.update", "rule.delete", "rule.create")
    found = rule_changes(app)
    assert found["status"] == "partial" and len(found["rows"]) == 1000
    assert found["truncated"] is True and found["total_rows"] == 1200
    assert found["note"] == (LACKS + PLAIN + WAIT % 3 + " Only the first 1000 rows are shown, "
                             "of the 1,200 the source could read.")


def test_the_actions_of_a_source_are_those_its_query_reads():
    assert sorted(platform.AUDIT_ACTIONS) == sorted(platform.AUDIT_QUERIES)
    for source, actions in platform.AUDIT_ACTIONS.items():
        assert "action=(%s) " % " ".join(actions) in platform.AUDIT_QUERIES[source]
