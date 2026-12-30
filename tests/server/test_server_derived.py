"""Masked fields stay masked in the normalised copy of an event (`trailgrep.server.derived`)."""

import copy

import pytest

from trailgrep.auth.scope import Grant, IndexScope
from trailgrep.server import derived
from trailgrep.server.scoped import Refused
from trailgrep.sources import get_source


def scope(*masked):
    return IndexScope("trail", [Grant("contractor", ["trail"], masked_fields=masked)])


def event(**changes):
    """A CloudTrail event as the pipeline stores it: the vendor's fields and `ecs`."""
    raw = {
        "_time": "2026-12-21T11:00:00Z", "_type": "aws:cloudtrail", "_index": "trail",
        "eventName": "CreateAccessKey", "eventSource": "iam.amazonaws.com",
        "awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.7",
        "userAgent": "aws-cli/2.0.1", "recipientAccountId": "111122223333",
        "userIdentity": {"type": "IAMUser", "userName": "alice", "accountId": "111122223333",
                         "arn": "arn:aws:iam::111122223333:user/alice",
                         "accessKeyId": "AKIAEXAMPLEEXAMPLE00"},
        "requestParameters": {"userName": "deploy-bot"},
    }
    raw.update(changes)
    raw["ecs"] = get_source("aws:cloudtrail").normalize(raw)
    return raw


def test_the_fixture_is_what_the_pipeline_stores():
    stored = event()["ecs"]
    assert stored["source"]["ip"] == "198.51.100.7"
    assert stored["user"]["target"]["name"] == "deploy-bot"
    assert stored["event"]["action"] == "CreateAccessKey"


def test_a_scope_without_masks_returns_the_event_as_it_is():
    stored = event()
    assert derived.mask_event(scope(), stored) is stored
    assert derived.tainted(scope(), stored) == []


def test_a_masked_vendor_field_takes_its_normalised_copy_with_it():
    stored = event()
    before = copy.deepcopy(stored)
    shown = derived.mask_event(scope("sourceIPAddress"), stored)
    assert "sourceIPAddress" not in shown
    assert "source" not in shown["ecs"], "ecs.source.ip was the masked address"
    # everything that did not come from the masked field is still there
    assert shown["ecs"]["event"] == stored["ecs"]["event"]
    assert shown["ecs"]["user"] == stored["ecs"]["user"]
    assert shown["ecs"]["cloud"] == stored["ecs"]["cloud"]
    assert stored == before, "the stored event is not changed"
    assert derived.tainted(scope("sourceIPAddress"), stored) == ["ecs.source.ip"]


def test_a_masked_subtree_takes_every_value_computed_from_it():
    stored = event()
    shown = derived.mask_event(scope("requestParameters.**"), stored)
    assert shown.get("requestParameters") in (None, {})
    assert "target" not in shown["ecs"]["user"]
    assert "198.51.100.7" == shown["ecs"]["source"]["ip"]
    lost = derived.tainted(scope("requestParameters.**"), stored)
    assert "ecs.user.target.name" in lost
    assert all(not path.startswith("ecs.source") for path in lost)
    for value in ("deploy-bot",):
        assert value not in repr(shown)


def test_a_value_the_normaliser_would_now_take_from_elsewhere_is_not_shown():
    # Without the masked field the normaliser falls back to another one. The stored
    # value came from the masked field, so it is removed and nothing is put in its place.
    stored = event()
    shown = derived.mask_event(scope("userIdentity.userName", "userIdentity.arn"), stored)
    assert "alice" not in repr(shown)
    assert "name" not in shown["ecs"].get("user", {})


def test_an_explicit_mask_on_a_normalised_field_still_works():
    shown = derived.mask_event(scope("ecs.user.**"), event())
    assert "user" not in shown["ecs"] and shown["ecs"]["source"]["ip"] == "198.51.100.7"
    assert shown["userIdentity"]["userName"] == "alice", "only what the role names"


def test_the_normalised_copy_of_an_unknown_source_cannot_be_checked_and_is_removed():
    stored = {"_type": "homegrown", "user": "alice", "ip": "198.51.100.7",
              "ecs": {"user": {"name": "alice"}, "source": {"ip": "198.51.100.7"}}}
    shown = derived.mask_event(scope("ip"), stored)
    assert shown == {"_type": "homegrown", "user": "alice"}
    # with no mask at all nothing is removed
    assert derived.mask_event(scope(), stored) == stored
    untyped = {"ip": "198.51.100.7", "ecs": {"source": {"ip": "198.51.100.7"}}}
    assert derived.mask_event(scope("ip"), untyped) == {}


def test_a_normaliser_that_fails_reproduces_nothing(monkeypatch):
    stored = event()

    def broken(_event):
        raise RuntimeError("no")

    monkeypatch.setattr(derived, "_normaliser", lambda _event: broken)
    assert "ecs" not in derived.mask_event(scope("sourceIPAddress"), stored)


def test_which_query_fields_can_name_a_normalised_field():
    for name in ("ecs.source.ip", "ecs", "**.ip", "*", "e*.user.name", "*.ip"):
        assert derived.names_normalised(name), name
    for name in ("sourceIPAddress", "userIdentity.arn", "requestParameters.**", "ecstatic",
                 "", None):
        assert not derived.names_normalised(name), name


# ------------------------------------------------- through the scoped query runner

def _run(text, *masked, **options):
    from trailgrep.auth.scope import DataScope
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.query import parse
    from trailgrep.query.execute import execute
    from trailgrep.server.scoped import run_scoped
    engine = FakeEngine()
    rows = []
    for number in range(6):
        rows.append(event(
            _time="2026-12-21T11:%02d:00Z" % number, _id="e%d" % number,
            sourceIPAddress="198.51.100.%d" % (7 if number < 4 else 9),
            eventName="CreateAccessKey" if number % 2 else "ConsoleLogin"))
    for row in rows:
        row.pop("_index", None)
    engine.add("trail", rows)
    grants = [Grant("contractor", ["trail"], masked_fields=masked)]
    return run_scoped(parse(text), engine, DataScope(grants), execute, None, None,
                      limit=options.get("limit", 100))


def test_a_search_on_a_normalised_copy_of_a_masked_field_finds_nothing():
    # Unmasked, the address is searchable under both names.
    assert len(_run("ecs.source.ip=198.51.100.7").events) == 4
    assert len(_run("sourceIPAddress=198.51.100.7").events) == 4
    # Masked, the vendor field is refused by name and its normalised copy matches nothing,
    # so a caller cannot find out which events came from an address by asking.
    found = _run("ecs.source.ip=198.51.100.7", "sourceIPAddress")
    assert found.events == []
    assert _run("198.51.100.7", "sourceIPAddress").events == []       # free text
    with pytest.raises(Refused):                    # a field glob that could name it
        _run("**.ip=198.51.100.7", "sourceIPAddress")
    assert _run("ecs.source.ip=*", "sourceIPAddress").events == []


def test_normalised_fields_that_did_not_come_from_a_masked_field_still_work():
    found = _run("ecs.event.action=CreateAccessKey", "sourceIPAddress")
    assert len(found.events) == 3
    for shown in found.events:
        assert "sourceIPAddress" not in shown and "source" not in shown["ecs"]
        assert shown["ecs"]["event"]["action"] == "CreateAccessKey"
    table = _run("* | stats count() by ecs.event.action | sort ecs.event.action",
                 "sourceIPAddress")
    assert table.rows == [["ConsoleLogin", 3], ["CreateAccessKey", 3]]


def test_grouping_by_a_normalised_copy_of_a_masked_field_shows_no_values():
    open_table = _run("* | stats count() by ecs.source.ip | sort ecs.source.ip")
    assert open_table.rows == [["198.51.100.7", 4], ["198.51.100.9", 2]]
    table = _run("* | stats count() by ecs.source.ip", "sourceIPAddress")
    assert "198.51.100" not in repr(table.rows)
    assert sum(row[-1] for row in table.rows) in (0, 6)   # one group with no value, or none
    top = _run("* | top 5 ecs.source.ip", "sourceIPAddress")
    assert "198.51.100" not in repr(top.rows)


def test_events_that_come_back_never_carry_the_copy():
    found = _run("*", "sourceIPAddress", "requestParameters.**")
    assert len(found.events) == 6
    text = repr(found.events)
    assert "198.51.100" not in text and "deploy-bot" not in text
    assert all(shown["ecs"]["user"]["name"] == "alice" for shown in found.events)


# ------------------------------------------------------------- alerts and their text

def _alert(**changes):
    sample = event()
    body = {
        "id": "alr_1", "rule_id": "aws.iam.key-made", "rule_name": "Access key created",
        "title": "alice made a key for deploy-bot from 198.51.100.7",
        "group": {"ecs.user.name": "alice", "ecs.source.ip": "198.51.100.7"},
        "fields": [{"label": "Actor", "value": "alice"},
                   {"label": "Target", "value": "deploy-bot"},
                   {"label": "Addresses", "value": "198.51.100.7, 198.51.100.9"},
                   {"label": "Region", "value": "us-east-1"}],
        "samples": [sample],
        "provenance": {
            "indexes": ["trail"], "runbook": [], "samples": {"stored": True},
            "title": ["ecs.user.name", "ecs.user.target.name", "ecs.source.ip"],
            "fields": [["ecs.user.name"], ["ecs.user.target.name"], ["ecs.source.ip"],
                       ["awsRegion"]],
            "group": {"ecs.user.name": ["ecs.user.name"],
                      "ecs.source.ip": ["ecs.source.ip"]}},
    }
    body.update(changes)
    return body


def _view(*masked):
    from trailgrep.auth.scope import DataScope
    from trailgrep.server.visibility import Visibility
    return Visibility(DataScope([Grant("contractor", ["trail"], masked_fields=masked)]))


def test_alert_text_made_from_a_normalised_copy_of_a_masked_field_is_withheld():
    shown = _view("sourceIPAddress", "requestParameters.**").alert(_alert())
    assert shown is not None, "a mask hides values, not the alert"
    text = repr(shown)
    assert "198.51.100" not in text and "deploy-bot" not in text
    # The actor is not masked and a sample the caller sees carries it, so it stays.
    assert shown["group"] == {"ecs.user.name": "alice"}
    assert shown["fields"] == [{"label": "Actor", "value": "alice"},
                               {"label": "Region", "value": "us-east-1"}]
    # A title made from normalised fields cannot be checked piece by piece.
    assert shown["title"] == "Access key created"
    assert set(shown["redacted"]) == {"sample_events", "group", "title", "fields"}
    assert "source" not in shown["samples"][0]["ecs"]


def test_a_value_no_visible_sample_carries_is_not_shown():
    # The group value came from an event the alert did not keep as a sample.
    alert = _alert(group={"ecs.user.name": "mallory"},
                   provenance=dict(_alert()["provenance"],
                                   group={"ecs.user.name": ["ecs.user.name"]}))
    shown = _view("sourceIPAddress").alert(alert)
    assert shown["group"] == {} and "group" in shown["redacted"]
    # and with no sample at all nothing made from a normalised field is shown
    bare = _view("sourceIPAddress").alert(_alert(samples=[]))
    assert bare["group"] == {} and bare["title"] == "Access key created"
    assert bare["fields"] == [{"label": "Region", "value": "us-east-1"}]


def test_a_caller_without_masks_sees_the_alert_as_stored():
    alert = _alert()
    assert _view().alert(alert) == alert


def test_a_glob_mask_does_not_withhold_text_made_from_a_plain_value():
    # `**.accessKeyId` could match below any object, but `awsRegion` and the actor's
    # name hold plain text in the samples, so nothing masked can be inside them.
    alert = _alert(group={"userIdentity.userName": "alice"},
                   title="alice made a key in us-east-1",
                   fields=[{"label": "Region", "value": "us-east-1"},
                           {"label": "Who", "value": "{'type': 'IAMUser', ...}"}],
                   provenance={"indexes": ["trail"], "runbook": [], "samples": {"stored": True},
                               "title": ["userIdentity.userName", "awsRegion"],
                               "fields": [["awsRegion"], ["userIdentity"]],
                               "group": {"userIdentity.userName": ["userIdentity.userName"]}})
    shown = _view("**.accessKeyId").alert(alert)
    assert shown["title"] == "alice made a key in us-east-1"
    assert shown["group"] == {"userIdentity.userName": "alice"}
    # text made from the whole `userIdentity` object holds the masked key id: withheld
    assert shown["fields"] == [{"label": "Region", "value": "us-east-1"}]
    assert set(shown["redacted"]) == {"sample_events", "fields"}
    assert "AKIAEXAMPLE" not in repr(shown)
    # without samples nothing says the fields hold plain values, so all of it is withheld
    bare = _view("**.accessKeyId").alert(dict(alert, samples=[]))
    assert bare["title"] == "Access key created" and bare["group"] == {}
