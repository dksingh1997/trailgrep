"""The audit trail evidence (`rule_changes`, `access_changes`) says what it does not hold.

Both tables read the `_audit` index. A change whose audit event still waited to be
indexed was missing from its table without a word, as it was from a search of the audit
log itself, and so were the changes that a search did not reach before it stopped at its
scan limit. A table that is cut at its row limit said so before, and still does.
"""

import pytest
from test_compliance_evidence import END, NOW, START, item, request
from test_compliance_packs import FOLDER

from trailgrep.api.testing import FakeApp
from trailgrep.compliance import packs, platform, render
from trailgrep.compliance.evidence import build

ACTOR = {"id": "usr_probe", "name": "probe", "type": "user"}
PLAIN = "From the product's audit trail (the _audit index)."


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
    assert found["truncated"] is cut
    assert found["note"] == (PLAIN + " Only the first 1000 rows are shown." if cut else PLAIN)
    # The table starts with the oldest change of the period.
    assert found["rows"][0][3] == "rule-00000"


def test_changes_that_still_wait_to_be_indexed_are_counted_next_to_the_table():
    app = trail_app()
    app.engine.add("audit", [change(1), change(2, "user.create")])
    waits(app, "rule.update", "rule_pack.install", "user.create", "query.run")
    evidence = collected(app)
    rules = item(evidence, "CC7.1", "rule-changes")
    assert len(rules["rows"]) == 1 and rules["truncated"] is True
    assert rules["note"] == (PLAIN + " Changes whose audit events still wait to be indexed "
                                     "are not in this table: 2.")
    access = item(evidence, "CC6.3", "access-changes")
    assert len(access["rows"]) == 1 and access["truncated"] is True
    assert access["note"].endswith("are not in this table: 1.")
    # The report a person reads says it too, also for a table with no row.
    assert render.page(evidence).decode("utf-8").count("still wait to be indexed") == 2
    empty = trail_app()
    empty.engine.add("audit", [change(2, "user.create")])
    waits(empty, "rule.delete")
    alone = rule_changes(empty)
    assert alone["status"] == "empty" and alone["truncated"] is True
    assert "are not in this table: 1." in alone["note"]
    page = render.page(collected(empty, ["CC7.1"])).decode("utf-8")
    assert "are not in this table: 1." in page


def test_a_waiting_event_of_another_kind_or_another_time_leaves_the_table_whole():
    app = trail_app()
    app.engine.add("audit", [change(1)])
    waits(app, "query.run", "user.create", "ruler.update")
    whole = rule_changes(app)
    assert whole["truncated"] is False and whole["note"] == PLAIN
    # A rule change that waits is counted in a period that holds its time, to the last
    # second of it, and in no other.
    waits(app, "rule.delete")
    assert rule_changes(app)["truncated"] is True
    assert rule_changes(app, START, END - 7200)["truncated"] is False
    assert rule_changes(app, END - 1800, END)["truncated"] is False
    late = trail_app()
    late.engine.add("audit", [change(1)])
    waits(late, "rule.delete", at=END + 0.5)
    assert rule_changes(late)["truncated"] is True
    waits(late, "rule.delete", at=END + 1.5)
    assert rule_changes(late)["note"].endswith("are not in this table: 1.")


def test_more_waiting_events_than_a_table_looks_at_are_said_to_be_more(monkeypatch):
    monkeypatch.setattr(platform, "WAITING_LOOK", 3, raising=False)
    app = trail_app()
    app.engine.add("audit", [change(1)])
    waits(app, "query.run", "query.run", "query.run")
    assert rule_changes(app)["truncated"] is False
    waits(app, "query.run")
    found = rule_changes(app)
    assert found["truncated"] is True
    assert found["note"] == (PLAIN + " More audit events wait to be indexed than were looked "
                                     "at (3), so further changes may be missing.")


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
    assert len(found["rows"]) == 1 and found["truncated"] is True
    assert "stopped at its scan limit" in found["note"]


def test_the_actions_of_a_source_are_those_its_query_reads():
    assert sorted(platform.AUDIT_ACTIONS) == sorted(platform.AUDIT_QUERIES)
    for source, actions in platform.AUDIT_ACTIONS.items():
        assert "action=(%s) " % " ".join(actions) in platform.AUDIT_QUERIES[source]
