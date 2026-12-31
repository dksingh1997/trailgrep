"""A detection that does not say `suppressed` is not suppressed, in both stores.

`Detection.suppressed` reads a detection without the field as not suppressed, and so
does the store in memory. The store on the database asked for `suppressed = false`, a
value such a record does not have, and left it out: of the detections a staging rule
is counted by (`hits_7d` beside the rule), of `list_detections(suppressed=False)` and of
the firing times a rule's dedup period is measured from. A detection is kept as it is
given, so one written by another program can be without the field.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0  # noqa: E402
from test_detect_routes import KEY_RULE, Env, doc  # noqa: E402

from trailgrep.api.testing import FakeApp  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.store import DetectionStore, StoreDetectionStore  # noqa: E402

RULE = "aws.iam.key"


def _detection(name, at=0, **more):
    found = {"detection_id": "d_" + name, "rule_id": RULE, "status": "staging",
             "dedup_key": "k", "_time": iso(T0 + at), "event_time": iso(T0 + at),
             "window_end": iso(T0 + at)}
    found.update(more)
    return found


def _filled(store):
    store.add_detection(_detection("said", 10, suppressed=False))
    store.add_detection(_detection("absent", 20))
    store.add_detection(_detection("null", 30, suppressed=None))
    store.add_detection(_detection("suppressed", 40, suppressed=True))
    return store


@pytest.fixture(params=["memory", "database"])
def store(request):
    if request.param == "memory":
        return _filled(DetectionStore())
    return _filled(StoreDetectionStore(FakeApp().store))


def _ids(detections):
    return [found["detection_id"] for found in detections]


def test_the_detections_that_are_not_suppressed_hold_one_that_does_not_say(store):
    assert _ids(store.list_detections(suppressed=False)) == ["d_said", "d_absent", "d_null"]
    assert _ids(store.list_detections(suppressed=True)) == ["d_suppressed"]
    assert _ids(store.list_detections()) == ["d_said", "d_absent", "d_null", "d_suppressed"]
    assert _ids(store.list_detections(rule_id=RULE, suppressed=False, limit=2)) == [
        "d_absent", "d_null"]
    assert _ids(store.list_detections(suppressed=False, start=T0 + 15, end=T0 + 35,
                                      time_field="_time")) == ["d_absent", "d_null"]


def test_the_count_of_a_staging_rule_holds_it(store):
    assert store.detection_counts([RULE], start=T0, status="staging") == {
        RULE: {"detections": 3, "last_fired_at": iso(T0 + 30)}}
    assert store.detection_counts([RULE], start=T0 + 25) == {
        RULE: {"detections": 1, "last_fired_at": iso(T0 + 30)}}
    assert store.detection_counts([RULE], start=T0, status="active") == {}
    assert store.detection_counts(["another.rule"], start=T0) == {}


def test_the_dedup_period_is_measured_from_it_too(store):
    assert store.fired_times(RULE, "k") == [T0 + 10, T0 + 20, T0 + 30]
    assert store.fired_times(RULE, "k", status="staging") == [T0 + 10, T0 + 20, T0 + 30]
    assert store.fired_times(RULE, "k", status="active") == []
    assert store.fired_times(RULE, "another key") == []


def test_the_figure_beside_a_staging_rule_counts_it(tmp_path):
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", doc(sinks=[], status="staging"), status=201)
    for name, more in (("said", {"suppressed": False}), ("absent", {}),
                       ("suppressed", {"suppressed": True})):
        env.service.detections.add_detection(_detection(name, 60, rule_id=KEY_RULE, **more))
    env.clock.time = T0 + 3600
    row = {item["id"]: item for item in env.ok("GET", "/v1/rules")["items"]}[KEY_RULE]
    assert (row["hits_7d"], row["last_fired_at"]) == (2, iso(T0 + 60))
