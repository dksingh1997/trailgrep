"""Evaluator: detections from stream buckets, scheduled queries and stored detections."""

import os
import random
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (T0, Transport, arn, bulk_rule, comparable, correlation_rule,  # noqa: E402
                             engine_with, key_event, read_event, slack_sink, spec_rule, stamp)

from trailgrep.detect import DetectionStore, Deliverer, Evaluator, StreamMatcher  # noqa: E402
from trailgrep.detect.alerting import epoch, iso  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402

KEY_RULE = "aws.iam.access-key-created-for-another-user"
READ_RULE = "aws.s3.bulk-object-read"
CORR_RULE = "aws.correlation.new-key-then-data-access"


def make(rule_id, query, **changes):
    doc = {"id": rule_id, "name": rule_id, "severity": "low", "query": query,
           "window": "5m", "every": "1m"}
    doc.update(changes)
    return validate_rule(doc)


def run(rules, events, ticks, mode=None, **options):
    """Feed every event, then tick at T0 + each offset. Returns (detections, store, evaluator)."""
    store = options.pop("store", None) or DetectionStore()
    evaluator = Evaluator(rules, store, engine_with(events), mode=mode, **options)
    for event in events:
        evaluator.observe(event, "test")    # the index `engine_with` puts the events in
    out = []
    for offset in ticks:
        out.extend(evaluator.tick(T0 + offset))
    assert not evaluator.errors, evaluator.errors
    return out, store, evaluator


# --------------------------------------------------------------------------- the record


def test_spec_rule_gives_the_detection_record_of_the_spec():
    event = key_event(60, _id="e1", _ingest_time=stamp(60.5))
    out, store, evaluator = run([spec_rule()], [event], [300])
    assert len(out) == 1
    detection = out[0]
    assert detection["_type"] == "trailgrep:detection"
    assert detection["_time"] == "2026-12-20T10:05:00.000Z"
    assert detection["detection_id"].startswith("d_") and len(detection["detection_id"]) == 28
    assert detection["rule_id"] == KEY_RULE
    assert detection["rule_name"] == "IAM access key created for another user"
    assert detection["severity"] == "high" and detection["status"] == "active"
    assert detection["tags"] == ["attack.persistence", "attack.t1098.001"]
    assert detection["group"] == {"userIdentity.arn": arn("alice")}
    assert detection["window_start"] == "2026-12-20T10:00:00.000Z"
    assert detection["window_end"] == "2026-12-20T10:05:00.000Z"
    assert detection["count"] == 1
    assert detection["title"] == "Access key created for deploy-bot by " + arn("alice")
    assert detection["fields"] == [{"label": "Source IP", "value": "198.51.100.4"}]
    assert detection["runbook"] == "https://example.com/runbooks/iam-keys"
    assert [sample["_id"] for sample in detection["samples"]] == ["e1"]
    assert detection["mode"] == "stream"
    assert detection["latency_ms"] == 239500          # 10:01:00.5 ingested, raised 10:05:00
    assert detection["suppressed"] is False
    assert store.get_detection(detection["detection_id"])["title"] == detection["title"]
    assert evaluator.last_run[KEY_RULE]["mode"] == "stream"


def test_title_variables_and_missing_values():
    rule = spec_rule(alert={"title": "{{ rule.name }} ({{ rule.severity }}): {{ count }} in "
                                     "{{ window }} by {{ userIdentity.userName }}{{ no.such }}",
                            "fields": [{"label": "Rule", "value": "{{ rule.id }}"},
                                       {"label": "Nothing", "value": "{{ missing }}"}]})
    out, _, _ = run([rule], [key_event(60), key_event(70, target="other")], [300])
    assert out[0]["title"] == "IAM access key created for another user (high): 2 in 5m by alice"
    assert out[0]["fields"][0] == {"label": "Rule", "value": KEY_RULE}
    assert out[0]["fields"][1] == {"label": "Nothing", "value": ""}
    assert out[0]["count"] == 2


def test_a_stats_rule_renders_its_columns_and_counts_events():
    events = [read_event(60 + number, key="k%d" % number, _id="r%d" % number)
              for number in range(4)]
    out, _, _ = run([bulk_rule()], events, [300])
    assert len(out) == 1
    assert out[0]["title"] == "4 object reads by " + arn("alice")
    assert out[0]["count"] == 4
    assert [sample["_id"] for sample in out[0]["samples"]] == ["r3", "r2", "r1", "r0"]
    assert out[0]["window_start"] == "2026-12-20T09:55:00.000Z"       # the rule's window is 10m


def test_one_alert_per_group_or_one_per_evaluation():
    events = [key_event(60, actor="alice"), key_event(61, actor="bob"), key_event(62, actor="bob")]
    grouped, _, _ = run([spec_rule()], events, [300])
    assert sorted(d["group"]["userIdentity.arn"] for d in grouped) == [arn("alice"), arn("bob")]
    single, _, _ = run([spec_rule(group_by=[])], events, [300])
    assert len(single) == 1 and single[0]["group"] == {} and single[0]["count"] == 3


# --------------------------------------------------------------------------- stream == scheduled

SAME_RULES = [
    ("filter, where, group", lambda: [spec_rule()]),
    ("stats by, where", lambda: [bulk_rule()]),
    ("no group", lambda: [make("test.any-read", "_type=aws:cloudtrail eventName=GetObject",
                               alert={"title": "{{ count }} reads, newest {{ requestParameters.key }}"})]),
    ("stats without by", lambda: [make(
        "test.total", "_type=aws:cloudtrail | stats count() as n, sum(bytes) as total "
                      "| where n > 6", alert={"title": "{{ n }} events, {{ total }} bytes"})]),
    ("two by fields, group on one", lambda: [make(
        "test.two-by", "_type=aws:cloudtrail eventName=GetObject | where bytes >= 10 "
                       "| stats count() as n, dc(requestParameters.key) as objects, "
                       "max(bytes) as most, values(region) as regions "
                       "by userIdentity.arn, region | where n >= 2",
        group_by=["userIdentity.arn"], window="10m", dedup="3m",
        alert={"title": "{{ userIdentity.arn }} in {{ region }}: {{ n }}/{{ objects }}"})]),
    ("several rules and a correlation", lambda: [spec_rule(), bulk_rule(), correlation_rule()]),
    ("every 5m", lambda: [bulk_rule(every="5m", window="15m")]),
    # Windows that the stream matcher reads from the larger nodes of its roll-up tree.
    ("a window of an hour", lambda: [bulk_rule(window="1h")]),
    ("a window of a day", lambda: [bulk_rule(window="1d"), spec_rule(window="6h")]),
]


def _traffic(seed=1, count=160):
    rng = random.Random(seed)
    events = []
    for number in range(count):
        offset = rng.randrange(0, 1500) + rng.random()
        actor = rng.choice(["alice", "bob", "carol", "dave"])
        if rng.random() < 0.25:
            event = key_event(offset, actor=actor, target=rng.choice([actor, "deploy-bot"]))
        else:
            event = read_event(offset, actor=actor, key=rng.choice("abcdef"))
            event["bytes"] = rng.choice([5, 50, 500])
            event["region"] = rng.choice(["us-east-1", "eu-west-1"])
        event["_id"] = "t%04d" % number
        events.append(event)
    return events


@pytest.mark.parametrize("name, rules", SAME_RULES, ids=[item[0] for item in SAME_RULES])
def test_stream_and_scheduled_give_the_same_detections(name, rules):
    events = _traffic()
    ticks = range(0, 1860, 60)
    streamed, stream_store, _ = run(rules(), events, ticks)
    scheduled, scheduled_store, _ = run(rules(), events, ticks, mode="scheduled")
    assert streamed, "the traffic should raise something"
    assert {d["mode"] for d in streamed} <= {"stream", "correlation"}
    assert {d["mode"] for d in scheduled} <= {"scheduled", "correlation"}
    assert comparable(streamed) == comparable(scheduled)
    assert comparable(stream_store.all_alerts()) == comparable(scheduled_store.all_alerts())


# A `where` after `stats` reads the columns of the stats row. A `values()` column holds a
# list, also when the group has one value, and the `where` of a stream rule must see that
# list as the `where` of the same rule run as a query does.

VALUES_READS = [("alice", "us-east-1"), ("alice", "us-east-1"), ("alice", "us-east-1"),
                ("bob", "us-east-1"), ("bob", "eu-west-1"), ("bob", "us-east-1"),
                ("carol", "eu-west-1"), ("carol", "eu-west-1"),
                ("dave", ["us-east-1", "ap-south-1"])]
#: The `where` after the stats, and the users it keeps where that does not depend on how
#: the query language compares a list with a string.
VALUES_WHERE = [
    ("mvcount(regions) >= 1", ["alice", "bob", "carol", "dave"]),
    ("mvcount(regions) = 1", ["alice", "carol"]),
    ("mvcount(regions) > 1", ["bob", "dave"]),
    ('regions="us-east-1"', None),
    ('regions!="us-east-1"', None),
    ('in(regions, "eu-west-1")', None),
    ('mvindex(regions, 0)="eu-west-1"', None),
    ('mvjoin(regions, "+")="us-east-1"', None),
    ('regions="eu-west-1" or n > 2', None),
]


@pytest.mark.parametrize("where, users", VALUES_WHERE, ids=[item[0] for item in VALUES_WHERE])
def test_a_where_on_a_values_column_reads_the_same_on_a_stream_as_in_a_query(where, users):
    events = [read_event(30 + number, actor=actor, region=region, _id="v%02d" % number)
              for number, (actor, region) in enumerate(VALUES_READS)]

    def rules():
        return [make("test.values-where",
                     "_type=aws:cloudtrail eventName=GetObject "
                     "| stats count() as n, values(region) as regions by userIdentity.userName "
                     "| where " + where,
                     group_by=["userIdentity.userName"],
                     alert={"title": "{{ userIdentity.userName }}: {{ regions }}",
                            "fields": [{"label": "Regions", "value": "{{ regions }}"},
                                       {"label": "Reads", "value": "{{ n }}"}]})]

    streamed, _, on_stream = run(rules(), events, [300])
    scheduled, _, as_query = run(rules(), events, [300], mode="scheduled")
    assert streamed, where
    assert {d["mode"] for d in streamed} == {"stream"}
    assert {d["mode"] for d in scheduled} == {"scheduled"}
    assert comparable(streamed) == comparable(scheduled)
    found = sorted(d["group"]["userIdentity.userName"] for d in streamed)
    if users is not None:
        assert found == users
    # The rows behind the detections, cell for cell: one value is still a list.
    rule = on_stream.rules["test.values-where"]

    def rows(outcomes):
        return sorted((record for outcome in outcomes for record in outcome.records),
                      key=lambda record: record["userIdentity.userName"])

    stream_rows = rows(on_stream._stream(rule, on_stream.plans[rule.id], T0 + 300))
    query_rows = rows(as_query._scheduled(rule, T0 + 300))
    assert stream_rows == query_rows
    assert [row["userIdentity.userName"] for row in stream_rows] == found
    assert all(isinstance(row["regions"], list) for row in stream_rows)
    if "alice" in found:
        alice = stream_rows[found.index("alice")]
        assert alice["regions"] == ["us-east-1"] and alice["n"] == 3


def test_same_events_and_clock_give_the_same_detections():
    events = _traffic(seed=4)
    rules = [spec_rule(), bulk_rule(), correlation_rule()]
    first, _, _ = run(rules, events, range(0, 1860, 60))
    shuffled = list(events)
    random.Random(8).shuffle(shuffled)
    second, _, _ = run(rules, shuffled, range(0, 1860, 60))
    assert first == second
    assert len({d["detection_id"] for d in first}) == len(first)


def test_ticking_twice_at_the_same_time_adds_nothing():
    store = DetectionStore()
    evaluator = Evaluator([spec_rule()], store, None)
    evaluator.observe(key_event(60))
    assert len(evaluator.tick(T0 + 120)) == 1
    assert evaluator.tick(T0 + 120) == []
    assert evaluator.tick(T0 + 130) == []                 # the same minute slot
    assert len(store.list_detections()) == 1


def test_a_new_evaluator_on_the_same_store_does_not_record_a_window_twice():
    store = DetectionStore()
    events = [key_event(60)]
    run([spec_rule()], events, [120], store=store)
    again, _, _ = run([spec_rule()], events, [120], store=store)        # as after a restart
    assert again == []
    assert len(store.list_detections()) == 1 and len(store.all_alerts()) == 1


# --------------------------------------------------------------------------- dedup


def test_repeats_inside_the_dedup_period_are_recorded_as_suppressed():
    events = [key_event(60, _id="a"), key_event(1900, _id="b"), key_event(3800, _id="c")]
    out, store, _ = run([spec_rule()], events, range(0, 4200, 60))        # dedup: 1h
    fired = [d for d in out if not d["suppressed"]]
    quiet = [d for d in out if d["suppressed"]]
    assert [d["window_end"] for d in fired] == [iso(T0 + 120), iso(T0 + 3840)]
    assert quiet and all(d["rule_id"] == KEY_RULE for d in quiet)
    assert all(store.get_detection(d["detection_id"])["suppressed"] for d in quiet)
    assert len(store.all_alerts()) == 2
    assert all("alert_id" not in d for d in quiet)


def test_dedup_is_per_group():
    events = [key_event(60, actor="alice"), key_event(200, actor="bob")]
    out, _, _ = run([spec_rule()], events, range(0, 600, 60))
    fired = [(d["group"]["userIdentity.arn"], d["window_end"]) for d in out if not d["suppressed"]]
    assert fired == [(arn("alice"), iso(T0 + 120)), (arn("bob"), iso(T0 + 240))]


def test_suppressed_detections_are_not_delivered():
    store = DetectionStore()
    transport = Transport()
    deliverer = Deliverer(store, [slack_sink()], transport=transport, sleep=lambda s: None,
                          now=lambda: T0 + 600)
    out, _, _ = run([spec_rule()], [key_event(60)], range(0, 600, 60), store=store,
                    deliverer=deliverer)
    assert len(out) > 1 and sum(1 for d in out if not d["suppressed"]) == 1
    assert deliverer.pending == 1
    records = deliverer.drain()
    assert [record["status"] for record in records] == ["delivered"]
    assert len(transport.requests) == 1


# --------------------------------------------------------------------------- late events


def test_a_late_event_raises_for_the_window_it_belongs_to():
    store = DetectionStore()
    evaluator = Evaluator([spec_rule()], store, None)
    for offset in range(0, 1260, 60):
        assert evaluator.tick(T0 + offset) == []
    # Arrives 19 minutes late: every window that held 10:01 has been evaluated already.
    evaluator.observe(key_event(60, _id="late"))
    out = evaluator.tick(T0 + 1260)
    assert [d["window_end"] for d in out] == [iso(T0 + offset) for offset in range(120, 420, 60)]
    assert [d["suppressed"] for d in out] == [False, True, True, True, True]
    assert all(d["_time"] == iso(T0 + 1260) for d in out)
    assert len(store.all_alerts()) == 1
    assert evaluator.tick(T0 + 1320) == []


def test_a_late_event_for_a_group_that_already_alerted_does_not_alert_again():
    store = DetectionStore()
    evaluator = Evaluator([spec_rule()], store, None)
    evaluator.observe(key_event(200, _id="on-time"))
    out = []
    for offset in range(0, 900, 60):
        out.extend(evaluator.tick(T0 + offset))
    assert sum(1 for d in out if not d["suppressed"]) == 1
    evaluator.observe(key_event(30, _id="late"))               # same principal, earlier minute
    late = evaluator.tick(T0 + 900)
    assert late and all(d["suppressed"] for d in late)
    assert len(store.all_alerts()) == 1


def test_an_event_more_than_an_hour_late_is_ignored():
    store = DetectionStore()
    evaluator = Evaluator([spec_rule()], store, None)
    evaluator.tick(T0 + 2 * 3600)
    assert evaluator.observe(key_event(60)) == 0
    assert evaluator.tick(T0 + 2 * 3600 + 60) == []
    assert evaluator.matcher.counters["dropped_late"] == 1


def test_a_late_event_can_complete_a_count():
    store = DetectionStore()
    evaluator = Evaluator([bulk_rule()], store, None)
    evaluator.observe(read_event(60, key="a", _id="1"))
    evaluator.observe(read_event(70, key="b", _id="2"))
    for offset in range(0, 1200, 60):
        assert evaluator.tick(T0 + offset) == []
    evaluator.observe(read_event(80, key="c", _id="3"))
    out = evaluator.tick(T0 + 1200)
    assert out and out[0]["count"] == 3 and not out[0]["suppressed"]
    assert out[0]["window_end"] == iso(T0 + 120)


# --------------------------------------------------------------------------- correlation


def _stored(store, rule_id, offset, entity, suppressed=False):
    store.add_detection({"detection_id": "d_%s_%d_%s" % (rule_id[-6:], offset, entity),
                         "rule_id": rule_id, "rule_name": rule_id, "severity": "high",
                         "status": "active", "_time": iso(T0 + offset),
                         "event_time": iso(T0 + offset), "window_end": iso(T0 + offset),
                         "group": {"userIdentity.arn": entity}, "suppressed": suppressed,
                         "dedup_key": "%s:%s" % (rule_id, entity), "title": "t"})


def _correlate(rule, stored, at=1800):
    store = DetectionStore()
    for rule_id, offset, entity in stored:
        _stored(store, rule_id, offset, entity)
    evaluator = Evaluator([rule], store, None)
    out = evaluator.tick(T0 + at)
    assert not evaluator.errors, evaluator.errors
    return out, store


def test_sequence_needs_the_order():
    right, store = _correlate(correlation_rule(), [(KEY_RULE, 300, "alice"), (READ_RULE, 720, "alice")])
    assert len(right) == 1
    detection = right[0]
    assert detection["mode"] == "correlation" and detection["rule_id"] == CORR_RULE
    assert detection["group"] == {"userIdentity.arn": "alice"}
    assert detection["count"] == 2 and detection["severity"] == "critical"
    assert [sample["rule_id"] for sample in detection["samples"]] == [READ_RULE, KEY_RULE]
    assert detection["window_start"] == iso(T0) and detection["window_end"] == iso(T0 + 1800)
    assert len(store.all_alerts()) == 1
    wrong, _ = _correlate(correlation_rule(), [(KEY_RULE, 720, "alice"), (READ_RULE, 300, "alice")])
    assert wrong == []
    apart, _ = _correlate(correlation_rule(), [(KEY_RULE, 300, "alice"), (READ_RULE, 720, "bob")])
    assert apart == []


def test_sequence_outside_within_does_not_fire():
    out, _ = _correlate(correlation_rule(within="10m"),
                        [(KEY_RULE, 300, "alice"), (READ_RULE, 1500, "alice")])
    assert out == []
    out, _ = _correlate(correlation_rule(within="10m"),
                        [(KEY_RULE, 1300, "alice"), (READ_RULE, 1500, "alice")])
    assert len(out) == 1


def test_all_of_fires_in_any_order():
    doc = {"sequence": None, "all_of": [KEY_RULE, READ_RULE]}
    rule = correlation_rule(**doc)
    assert rule.correlation_kind == "all_of"
    for stored in ([(KEY_RULE, 300, "alice"), (READ_RULE, 720, "alice")],
                   [(KEY_RULE, 720, "alice"), (READ_RULE, 300, "alice")]):
        out, _ = _correlate(rule, stored)
        assert [d["group"]["userIdentity.arn"] for d in out] == ["alice"]
    out, _ = _correlate(rule, [(KEY_RULE, 300, "alice"), (KEY_RULE, 400, "alice")])
    assert out == []


def test_any_of_counts_distinct_rules():
    third = "test.third-rule"
    rule = correlation_rule(sequence=None,
                            any_of={"count": 2, "rules": [KEY_RULE, READ_RULE, third]})
    out, _ = _correlate(rule, [(KEY_RULE, 300, "alice"), (third, 400, "alice"),
                               (READ_RULE, 500, "bob"), (READ_RULE, 600, "bob")])
    assert [d["group"]["userIdentity.arn"] for d in out] == ["alice"]


def test_correlation_runs_after_its_members_in_the_same_tick():
    events = [key_event(60, _id="k")] + [read_event(120 + n, key="k%d" % n, _id="r%d" % n)
                                         for n in range(3)]
    out, store, _ = run([correlation_rule(), bulk_rule(), spec_rule()], events, [180])
    assert [d["rule_id"] for d in out] == [KEY_RULE, READ_RULE, CORR_RULE]
    assert out[2]["group"] == {"userIdentity.arn": arn("alice")}
    assert len(store.all_alerts()) == 3


# --------------------------------------------------------------------------- exceptions


def _exception(filter_text, rule_id=KEY_RULE, **more):
    doc = {"id": "exc_1", "rule_id": rule_id, "filter": filter_text,
           "reason": "the deploy pipeline does this", "author": "alice"}
    doc.update(more)
    return doc


@pytest.mark.parametrize("mode", [None, "scheduled"])
def test_an_exception_takes_matching_events_away(mode):
    events = [key_event(60, actor="alice"), key_event(70, actor="bob")]
    exception = _exception("userIdentity.userName=alice")
    out, _, evaluator = run([spec_rule()], events, [300], mode=mode, exceptions=[exception])
    assert [d["group"]["userIdentity.arn"] for d in out] == [arn("bob")]
    found = evaluator.exceptions.for_rule(KEY_RULE)[0]
    assert found.author == "alice" and found.reason == "the deploy pipeline does this"
    # An exception of another rule changes nothing.
    other = _exception("userIdentity.userName=alice", rule_id=READ_RULE)
    out, _, _ = run([spec_rule()], events, [300], mode=mode, exceptions=[other])
    assert len(out) == 2


@pytest.mark.parametrize("mode", [None, "scheduled"])
def test_an_exception_stops_at_its_expiry(mode):
    events = [key_event(60, actor="alice"), key_event(400, actor="alice")]
    exception = _exception("userIdentity.userName=alice", expires_at=stamp(300))
    out, _, _ = run([spec_rule(dedup="1m")], events, range(0, 780, 60), mode=mode,
                    exceptions=[exception])
    assert out, "the event after the expiry raises"
    assert all(epoch(d["samples"][0]["_time"]) == T0 + 400 for d in out)
    assert out[0]["window_end"] == iso(T0 + 420)


@pytest.mark.parametrize("mode", [None, "scheduled"])
def test_an_exception_on_a_result_column_drops_the_row(mode):
    events = [read_event(60 + n, actor=actor, key="k%d" % n, _id="%s%d" % (actor, n))
              for actor in ("alice", "bob") for n in range(3)]
    exception = _exception('userIdentity.arn="%s"' % arn("bob"), rule_id=READ_RULE)
    out, _, _ = run([bulk_rule()], events, [300], mode=mode, exceptions=[exception])
    assert [d["group"]["userIdentity.arn"] for d in out] == [arn("alice")]


def test_an_exception_added_later_applies_to_events_already_counted():
    store = DetectionStore()
    evaluator = Evaluator([spec_rule(dedup="1m")], store, None)
    evaluator.observe(key_event(60, actor="alice"))
    assert len(evaluator.tick(T0 + 120)) == 1
    evaluator.set_exceptions([_exception('userIdentity.arn="%s"' % arn("alice"))])
    assert evaluator.tick(T0 + 180) == []            # the group value is excepted at once
    assert evaluator.observe(key_event(200, actor="alice")) == 0
    assert evaluator.matcher.counters["excepted"] == 1


def test_a_bad_exception_is_reported_and_ignored():
    out, _, evaluator = run([spec_rule()], [key_event(60)], [300],
                            exceptions=[_exception("userIdentity.userName=alice | stats count()")])
    assert len(out) == 1
    assert evaluator.exceptions.errors and "filter" in evaluator.exceptions.errors[0]["error"]


# --------------------------------------------------------------------------- staging, paused


def test_a_staging_rule_records_and_never_delivers():
    store = DetectionStore()
    transport = Transport()
    deliverer = Deliverer(store, [slack_sink()], transport=transport, sleep=lambda s: None,
                          now=lambda: T0 + 300)
    out, _, _ = run([spec_rule(status="staging")], [key_event(60)], [120, 180], store=store,
                    deliverer=deliverer)
    assert [d["status"] for d in out] == ["staging", "staging"]
    assert [d["suppressed"] for d in out] == [False, True]
    assert len(store.list_detections()) == 2
    assert store.all_alerts() == []
    assert deliverer.pending == 0 and deliverer.drain() == [] and transport.requests == []
    assert store.list_deliveries() == []


def test_what_a_rule_raised_in_staging_does_not_silence_it_once_active():
    store = DetectionStore()
    run([spec_rule(status="staging")], [key_event(60)], [120], store=store)
    out, _, _ = run([spec_rule()], [key_event(60)], [180], store=store)
    assert [d["suppressed"] for d in out] == [False]
    assert len(store.all_alerts()) == 1


def test_a_paused_rule_is_not_evaluated():
    out, _, evaluator = run([spec_rule(status="paused")], [key_event(60)], [300])
    assert out == [] and evaluator.last_run == {}


# --------------------------------------------------------------------------- schedule, errors


def test_every_decides_when_a_rule_runs():
    rule = make("test.slow", "_type=aws:cloudtrail eventName=GetObject", window="10m", every="5m")
    store = DetectionStore()
    evaluator = Evaluator([rule], store, None)
    evaluator.observe(read_event(30))
    evaluator.tick(T0 + 0)
    assert evaluator.tick(T0 + 60) == [] and evaluator.tick(T0 + 240) == []
    out = evaluator.tick(T0 + 305)
    assert [d["window_end"] for d in out] == [iso(T0 + 300)]
    assert out[0]["_time"] == iso(T0 + 305)


def test_missed_evaluations_are_caught_up():
    store = DetectionStore()
    evaluator = Evaluator([spec_rule(dedup="1m")], store, None, catch_up=3)
    evaluator.tick(T0)
    evaluator.observe(key_event(60))
    out = evaluator.tick(T0 + 600)             # nine evaluations were missed
    assert [d["window_end"] for d in out] == []
    evaluator.observe(key_event(900))
    out = evaluator.tick(T0 + 1200)
    # Windows ending 10:16 to 10:20 hold the event; only the last four evaluations ran.
    assert [d["window_end"] for d in out] == [iso(T0 + offset) for offset in (1020, 1080, 1140, 1200)]


def test_scheduled_rules_wait_for_the_engine_lag():
    rule = make("test.avg", "_type=aws:cloudtrail eventName=GetObject "
                            "| stats avg(bytes) as mean by userIdentity.arn | where mean > 10",
                group_by=["userIdentity.arn"])
    event = read_event(100, bytes=500)
    store = DetectionStore()
    evaluator = Evaluator([rule], store, engine_with([event]), lag=30)
    assert evaluator.tick(T0 + 120) == []             # 10:02:00 is not evaluated before 10:02:30
    out = evaluator.tick(T0 + 150)
    assert [d["window_end"] for d in out] == [iso(T0 + 120)]
    assert out[0]["mode"] == "scheduled" and out[0]["samples"][0]["bytes"] == 500


def test_one_failing_rule_does_not_stop_the_others():
    broken = make("test.needs-engine", "_type=aws:cloudtrail | stats avg(bytes) as b | where b > 1")
    store = DetectionStore()
    evaluator = Evaluator([broken, spec_rule()], store, None)       # no engine at all
    evaluator.observe(key_event(60))
    out = evaluator.tick(T0 + 120)
    assert [d["rule_id"] for d in out] == [KEY_RULE]
    assert "search engine" in evaluator.errors["test.needs-engine"]["error"]
    assert evaluator.errors["test.needs-engine"]["time"] == iso(T0 + 120)


def test_a_stream_rule_uses_the_engine_until_its_buckets_cover_the_window():
    events = [key_event(60, _id="before")]
    matcher = StreamMatcher([spec_rule()], since=T0 + 200)          # the matcher started late
    store = DetectionStore()
    evaluator = Evaluator([spec_rule(dedup="1m")], store, engine_with(events), matcher=matcher)
    first = evaluator.tick(T0 + 240)
    assert [d["mode"] for d in first] == ["scheduled"]
    matcher.observe(key_event(520, _id="after"))
    later = evaluator.tick(T0 + 540)
    # Windows that start before 10:03:20 are read from the engine; 10:04-10:09 from buckets.
    assert [(d["mode"], d["window_end"]) for d in later] == [
        ("scheduled", iso(T0 + 300)), ("scheduled", iso(T0 + 360)), ("stream", iso(T0 + 540))]


def test_on_detection_gets_every_recorded_detection_and_may_fail():
    seen = []
    out, _, _ = run([spec_rule()], [key_event(60)], [120, 180], on_detection=seen.append)
    assert seen == out and len(seen) == 2

    def explode(detection):
        raise RuntimeError("index is down")

    store = DetectionStore()
    evaluator = Evaluator([spec_rule()], store, None, on_detection=explode)
    evaluator.observe(key_event(60))
    assert len(evaluator.tick(T0 + 120)) == 1
    assert "index is down" in evaluator.errors["_on_detection"]["error"]


def test_changing_the_rules_keeps_the_schedule():
    store = DetectionStore()
    evaluator = Evaluator([spec_rule()], store, None)
    evaluator.observe(key_event(60))
    assert len(evaluator.tick(T0 + 120)) == 1
    evaluator.set_rules([spec_rule(name="Renamed"), bulk_rule()])
    assert evaluator.tick(T0 + 120) == []
    out = evaluator.tick(T0 + 180)
    assert [(d["rule_name"], d["suppressed"]) for d in out] == [("Renamed", True)]


def test_detection_iso_preserves_utc_millisecond_truncation():
    assert iso(0) == "1970-01-01T00:00:00.000Z"
    assert iso(-0.0001) == "1969-12-31T23:59:59.999Z"
    assert iso(951782400.1259) == "2000-02-29T00:00:00.125Z"
    assert iso(1797775200.999999) == "2026-12-20T14:00:00.999Z"
