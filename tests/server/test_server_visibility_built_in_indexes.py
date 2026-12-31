"""`Visibility` and the built-in indexes: what one view says of an index name, an event,
an alert and a case, for roles that differ in the permission of a built-in index only.

No pattern reaches `_audit`, `_usage` or `_detections`, `*` neither: a permission grants
each. A stored record names one as the engine holds it (`audit`) or as a query writes
it (`_audit`). The view took `audit` for an ordinary index, which `*` matches, and
took a caller with `*` for one who reads everything.
"""

import pytest

from trailgrep.auth.scope import DataScope, Grant
from trailgrep.server import scoped
from trailgrep.server.visibility import Visibility, built_in_index

EVENT = {"_time": "2026-12-20T10:00:00Z", "action": "auth.login_failed", "user": "pat",
         "src": "192.0.2.40"}


def view(*built_in, **role):
    """The view of a caller with one role that holds `*` and these built-in indexes."""
    return Visibility(DataScope([Grant("role", role.pop("indexes", ["*"]),
                                       system_indexes=built_in, **role)]))


#: Who reads what: by the built-in indexes a role's permissions grant.
STAR = view()
ALERTS = view("_detections")
AUDIT = view("_detections", "_audit")
EVERY = view("_detections", "_audit", "_usage")
SYSTEM = Visibility(None)


def alert(**origin):
    return {"id": "alr_1", "rule_id": "r1", "title": "Refused for pat", "samples": [],
            "provenance": dict(origin)}


class Store(object):
    """As much of a store as `Visibility.case` asks for."""

    def __init__(self, *alerts):
        self.alerts = {item["id"]: item for item in alerts}

    def find(self, kind, ident):
        body = self.alerts.get(ident)
        return None if body is None else type("Record", (), {"id": ident, "body": body})()


def test_a_name_on_a_record_that_stands_for_a_built_in_index():
    assert built_in_index("audit") == built_in_index("_audit") == "_audit"
    assert built_in_index("usage") == "_usage" and built_in_index("detections") == "_detections"
    for ordinary in ("main", "audits", "audit-2026", "*", "a*", "", None, 7, ["audit"]):
        assert built_in_index(ordinary) is None, ordinary
    # A name no index can take is answered as written: no scope grants it.
    assert built_in_index("_other") == "_other"


def test_who_sees_every_alert_as_stored():
    assert SYSTEM.as_stored and EVERY.as_stored
    for limited in (STAR, ALERTS, AUDIT):
        assert limited.unrestricted and not limited.as_stored
    # A filter or a mask on the role that grants the built-in indexes: not whole.
    assert not view("_detections", "_audit", "_usage", masked_fields=["src"]).as_stored
    assert not view("_detections", "_audit", "_usage",
                    restriction_filter="user=pat").as_stored
    assert not view("_detections", "_audit", "_usage", indexes=["main"]).as_stored


@pytest.mark.parametrize("name", ["audit", "_audit"])
def test_an_index_an_event_and_a_copy_read_from_the_audit_log(name):
    for without in (STAR, ALERTS):
        assert without.reads(name) is False and without.reads("main") is True
        assert without.event(name, EVENT) is None
        assert without.event(None, dict(EVENT, _index=name)) is None
        assert without.event("main", EVENT) == EVENT
        assert without.read_from(name) is None
    for with_it in (AUDIT, EVERY, SYSTEM):
        assert with_it.reads(name) is True
        assert with_it.event(name, EVENT) == EVENT
        assert with_it.read_from(name)["whole"] is True
    masked = view("_detections", "_audit", masked_fields=["src"])
    assert masked.event(name, EVENT) == {key: value for key, value in EVENT.items()
                                         if key != "src"}
    assert masked.read_from(name)["whole"] is False


ORIGINS = {
    "read": dict(indexes=["audit"], indexes_from="read"),
    "rule": dict(indexes=["_audit"], indexes_from="rule"),
    "rule and every index": dict(indexes=["*", "_audit"], indexes_from="rule"),
    "read with another": dict(indexes=["main", "audit"], indexes_from="read"),
}


@pytest.mark.parametrize("origin", sorted(ORIGINS))
def test_an_alert_that_names_the_audit_log(origin):
    found = alert(**ORIGINS[origin])
    for without in (STAR, ALERTS):
        assert without.alert(found) is None and without.alerts([found]) == []
        assert without.alert_in_full(Store(found), "alr_1") is False
    for with_it in (AUDIT, EVERY, SYSTEM):
        assert with_it.alert(found) == found and with_it.alerts([found]) == [found]
        assert with_it.alert_in_full(Store(found), "alr_1") is True


def test_an_alert_whose_sample_alone_says_it():
    found = dict(alert(), samples=[dict(EVENT, _index="audit")])
    assert STAR.alert(found) is None and ALERTS.alert(found) is None
    assert AUDIT.alert(found) == found and EVERY.alert(found) == found


@pytest.mark.parametrize("origin", [dict(indexes=["main"], indexes_from="read"),
                                    dict(indexes=["*"], indexes_from="rule"), dict()],
                         ids=["read", "every index", "says nothing"])
def test_an_alert_that_names_no_built_in_index_is_shown_as_before(origin):
    found = alert(**origin)
    for each in (STAR, ALERTS, AUDIT, EVERY, SYSTEM):
        assert each.alert(found) == found


def test_the_usage_index_and_the_detections_index():
    usage = alert(indexes=["usage"], indexes_from="read")
    assert AUDIT.alert(usage) is None and EVERY.alert(usage) == usage
    made_from_alerts = alert(indexes=["detections"], indexes_from="read")
    assert STAR.alert(made_from_alerts) is None, "no `alerts:read`: not `_detections`"
    for each in (ALERTS, AUDIT, EVERY):
        assert each.alert(made_from_alerts) == made_from_alerts
    # `_detections` holds text of any index: a role that reads one index does not
    # read it through an alert, as it does not by a search.
    one_index = view("_detections", "_audit", indexes=["main"])
    assert one_index.alert(made_from_alerts) is None
    assert one_index.alert(alert(indexes=["audit"], indexes_from="read")) is not None


def test_a_case_with_such_an_alert_or_such_a_pinned_event():
    found = alert(indexes=["audit"], indexes_from="read")
    store = Store(found)

    def case(**body):
        return type("Record", (), {"id": "case_1", "body": body})()

    linked = case(alerts=["alr_1"])
    by_event = case(pins=[{"event": dict(EVENT, _index="audit")}])
    by_origin = case(pins=[{"event": dict(EVENT), "origin": {"index": "_audit"}}])
    by_read = case(pins=[{"event": dict(EVENT), "stored": {"index": "audit", "whole": True}}])
    ordinary = case(alerts=[], pins=[{"event": dict(EVENT, _index="main")},
                                     {"kind": "note", "text": "hello"}])
    for record in (linked, by_event, by_origin, by_read):
        assert STAR.case(store, record) is False and ALERTS.case(store, record) is False
        assert AUDIT.case(store, record) is True and EVERY.case(store, record) is True
        assert SYSTEM.case(store, record) is True
    for each in (STAR, ALERTS, AUDIT, EVERY, SYSTEM):
        assert each.case(store, ordinary) is True


def test_a_caller_who_reads_every_index_and_a_part_of_the_audit_log():
    """Two roles: one reads every index, the other grants the audit log with a filter.
    What the audit log made is judged by that filter, as for any index that is read in
    part; what cannot be judged is not shown."""
    part = Visibility(DataScope([
        Grant("wide", ["*"]),
        Grant("own-entries", ["none"], "user=pat", system_indexes=["_audit"])]))
    assert part.unrestricted and not part.as_stored
    stored = {"indexes": ["audit"], "indexes_from": "read", "samples": {"stored": True},
              "events": {"all": True}}
    mine = dict(alert(**stored), group={"user": "pat"},
                samples=[dict(EVENT, _index="audit")])
    theirs = dict(alert(**stored), group={"user": "sam"},
                  samples=[dict(EVENT, _index="audit", user="sam")])
    assert part.alert(mine) == mine and part.alert(theirs) is None
    assert part.alert(alert(indexes=["main"], indexes_from="read")) is not None

    def case(**body):
        return type("Record", (), {"id": "case_1", "body": body})()

    store = Store()
    sent_in = case(pins=[{"event": dict(EVENT, _index="audit")}])
    assert part.case(store, sent_in) is False, "a copy the server did not read itself"
    read = part.read_from("audit")
    assert read is not None and read["whole"] is True
    assert part.case(store, case(pins=[{"event": dict(EVENT), "stored": read}])) is True
    assert part.case(store, case(pins=[{"event": dict(EVENT, user="sam"),
                                        "stored": read}])) is False
    assert part.case(store, case(pins=[{"event": dict(EVENT, _index="main")}])) is True


def test_what_a_search_of_detections_leaves_out():
    """`_made_from_hidden`: the filter for the built-in indexes a scope does not read
    whole, by both names of each, or None when there is nothing to leave out."""
    assert scoped._made_from_hidden(EVERY.scope) is None
    audit = scoped._made_from_hidden(AUDIT.scope)
    assert '"usage"' in audit and '"_usage"' in audit and "audit" not in audit
    both = scoped._made_from_hidden(ALERTS.scope)
    for name in ('"audit"', '"_audit"', '"usage"', '"_usage"'):
        assert name in both, name
    assert "provenance.indexes" in both and "samples._index" in both
    # A part of the audit log is not the whole of it: its detections are left out.
    part = view("_detections", "_audit", "_usage", restriction_filter="user=pat")
    assert '"audit"' in scoped._made_from_hidden(part.scope)
