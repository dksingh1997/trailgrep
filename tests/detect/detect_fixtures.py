"""Rules and events shared by the detection tests. All of it is synthetic."""

import textwrap

import yaml

from trailgrep.detect.rules import parse_rule_text

# 2026-12-20T10:00:00Z
T0 = 1797760800.0

SPEC_RULE = """
id: aws.iam.access-key-created-for-another-user
name: IAM access key created for another user
description: >
  A principal created an access key for a different IAM user, a common persistence step.
severity: high
status: active
query: |
  _type=aws:cloudtrail eventName=CreateAccessKey not errorCode:*
  | where `userIdentity.userName` != `requestParameters.userName`
window: 5m
every: 1m
group_by: [userIdentity.arn]
dedup: 1h
tags: [attack.persistence, attack.t1098.001]
sinks: [secops-slack]
alert:
  title: "Access key created for {{ requestParameters.userName }} by {{ userIdentity.arn }}"
  fields:
    - {label: Source IP, value: "{{ sourceIPAddress }}"}
  runbook: https://example.com/runbooks/iam-keys
references: []
author: Trailgrep
license: Apache-2.0
tests:
  - name: fires when the target differs
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/alice", userName: alice},
         requestParameters: {userName: deploy-bot}, sourceIPAddress: 198.51.100.4}
    expect: {alerts: 1}
  - name: quiet when a user rotates their own key
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/alice", userName: alice},
         requestParameters: {userName: alice}}
    expect: {alerts: 0}
"""

BULK_READ_RULE = """
id: aws.s3.bulk-object-read
name: Bulk object reads by one principal
severity: medium
query: |
  _type=aws:cloudtrail eventName=GetObject
  | stats count() as n, dc(requestParameters.key) as objects by userIdentity.arn
  | where n >= 3
window: 10m
every: 1m
group_by: [userIdentity.arn]
tags: [attack.collection, attack.t1530]
alert:
  title: "{{ n }} object reads by {{ userIdentity.arn }}"
tests:
  - name: three reads
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: GetObject,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/alice"}, requestParameters: {key: a}}
      - {_time: "2026-12-20T10:02:00Z", _type: "aws:cloudtrail", eventName: GetObject,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/alice"}, requestParameters: {key: b}}
      - {_time: "2026-12-20T10:03:00Z", _type: "aws:cloudtrail", eventName: GetObject,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/alice"}, requestParameters: {key: c}}
      - {_time: "2026-12-20T10:03:30Z", _type: "aws:cloudtrail", eventName: GetObject,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/bob"}, requestParameters: {key: c}}
    expect: {alerts: 1, groups: ["arn:aws:iam::111122223333:user/alice"]}
  - name: two reads are not enough
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: GetObject,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/alice"}, requestParameters: {key: a}}
      - {_time: "2026-12-20T10:02:00Z", _type: "aws:cloudtrail", eventName: GetObject,
         userIdentity: {arn: "arn:aws:iam::111122223333:user/alice"}, requestParameters: {key: b}}
    expect: {alerts: 0}
"""

CORRELATION_RULE = """
id: aws.correlation.new-key-then-data-access
type: correlation
name: Access key created, then bulk object reads, by the same principal
severity: critical
entity: userIdentity.arn
within: 30m
sequence:
  - aws.iam.access-key-created-for-another-user
  - aws.s3.bulk-object-read
tests:
  - name: key first, then reads
    now: "2026-12-20T10:30:00Z"
    detections:
      - {_time: "2026-12-20T10:05:00Z", rule_id: aws.iam.access-key-created-for-another-user, entity: alice}
      - {_time: "2026-12-20T10:12:00Z", rule_id: aws.s3.bulk-object-read, entity: alice}
    expect: {alerts: 1, groups: [alice]}
  - name: reads first is the wrong order
    now: "2026-12-20T10:30:00Z"
    detections:
      - {_time: "2026-12-20T10:12:00Z", rule_id: aws.iam.access-key-created-for-another-user, entity: alice}
      - {_time: "2026-12-20T10:05:00Z", rule_id: aws.s3.bulk-object-read, entity: alice}
    expect: {alerts: 0}
  - name: different principals do not correlate
    now: "2026-12-20T10:30:00Z"
    detections:
      - {_time: "2026-12-20T10:05:00Z", rule_id: aws.iam.access-key-created-for-another-user, entity: alice}
      - {_time: "2026-12-20T10:12:00Z", rule_id: aws.s3.bulk-object-read, entity: bob}
    expect: {alerts: 0}
"""


def rule(text, **changes):
    """A Rule from YAML text, with top-level keys replaced or added."""
    doc = yaml.safe_load(textwrap.dedent(text))
    doc.update(changes)
    return parse_rule_text(yaml.safe_dump(doc, sort_keys=False))


def spec_rule(**changes):
    return rule(SPEC_RULE, **changes)


def bulk_rule(**changes):
    return rule(BULK_READ_RULE, **changes)


def correlation_rule(**changes):
    return rule(CORRELATION_RULE, **changes)


def stamp(seconds):
    """RFC 3339 for T0 + seconds."""
    from trailgrep.detect.alerting import iso
    return iso(T0 + seconds)


def key_event(seconds, actor="alice", target="deploy-bot", ip="198.51.100.4", **extra):
    """A CreateAccessKey event at T0 + seconds."""
    event = {
        "_time": stamp(seconds), "_type": "aws:cloudtrail", "eventName": "CreateAccessKey",
        "userIdentity": {"arn": "arn:aws:iam::111122223333:user/%s" % actor, "userName": actor},
        "requestParameters": {"userName": target}, "sourceIPAddress": ip,
    }
    event.update(extra)
    return event


def read_event(seconds, actor="alice", key="a", **extra):
    """A GetObject event at T0 + seconds."""
    event = {
        "_time": stamp(seconds), "_type": "aws:cloudtrail", "eventName": "GetObject",
        "userIdentity": {"arn": "arn:aws:iam::111122223333:user/%s" % actor, "userName": actor},
        "requestParameters": {"key": key},
    }
    event.update(extra)
    return event


def arn(actor):
    return "arn:aws:iam::111122223333:user/%s" % actor


def write(tmp_path, name, text):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text))
    return str(path)


class Transport(object):
    """An injected sink transport: records requests, answers from a queue, opens nothing."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def __call__(self, request):
        from trailgrep.sinks import Response, TransportError
        self.requests.append(request)
        answer = self.answers.pop(0) if self.answers else 200
        if answer == "timeout":
            raise TransportError("timed out")
        return Response(int(answer), {}, b"ok")


def slack_sink(name="secops-slack", **options):
    from trailgrep.sinks import get_sink_type
    sink = {"id": "snk_" + name, "name": name, "type": "slack",
            "config": get_sink_type("slack").example_config()}
    sink.update(options)
    return sink


def engine_with(events, index="test"):
    from trailgrep.engine.fake import FakeEngine
    engine = FakeEngine()
    engine.create_index(index)
    if events:
        engine.add(index, [dict(event) for event in events])
    return engine


def comparable(detections):
    """Detections without the one field that names how they were found."""
    out = []
    for detection in detections:
        detection = dict(detection)
        detection.pop("mode", None)
        out.append(detection)
    return out
