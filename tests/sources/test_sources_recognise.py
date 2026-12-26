"""Recognising a source type from content: `trailgrep.sources.recognise`."""

import json

import pytest

from trailgrep.sources import list_sources
from trailgrep.sources.recognise import best, recognise, record_names


def sample_records(source):
    return [sample for sample in source.samples or () if isinstance(sample, dict)]


def test_every_json_source_type_recognises_its_own_reference_events():
    """A source type's own samples must come back as that source type, or as one that
    shares its format (the result must at least contain it)."""
    missed = []
    checked = 0
    for source in list_sources():
        if source.id.startswith("custom:"):
            continue
        records = [record for record in sample_records(source)
                   if not (len(record) == 1 and isinstance(record.get("message"), str))]
        if not records:
            continue
        checked += 1
        found = [candidate.source_type for candidate in recognise(records, limit=5)]
        if source.id not in found:
            missed.append((source.id, found))
    assert checked >= 30
    assert missed == []


def test_line_sources_are_recognised_by_their_parser():
    lines = [{"message": '{"ts":1774911641.78,"uid":"CHh","id.orig_h":"172.17.0.2","id.orig_p":36844,'
                         '"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","query":"example.org",'
                         '"qtype_name":"A","rcode_name":"NOERROR"}'}]
    assert recognise(lines) != []  # a Zeek JSON line is read by a Zeek parser
    flow = [{"message": "2 111122223333 eni-0a1b2c3d 198.51.100.7 203.0.113.9 44321 443 6 12 4096 "
                        "1797768000 1797768060 ACCEPT OK"}] * 5
    found = recognise(flow)
    assert found and found[0].source_type == "aws:vpcflow"
    assert found[0].score >= 0.8 and "5 of 5" in found[0].evidence


def test_cloudtrail_is_recognised_whatever_the_file_is_called():
    record = {"eventVersion": "1.08", "eventTime": "2026-12-20T10:00:00Z",
              "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey",
              "awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.7",
              "userAgent": "aws-cli/2.15", "eventID": "1", "eventType": "AwsApiCall",
              "recipientAccountId": "111122223333", "requestParameters": {"userName": "x"},
              "responseElements": None, "readOnly": False, "managementEvent": True,
              "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/x",
                               "accountId": "111122223333", "userName": "x",
                               "principalId": "AIDAEXAMPLE", "accessKeyId": "AKIAEXAMPLE"}}
    found = best([record] * 3)
    assert found is not None and found.source_type == "aws:cloudtrail"
    # The same events inside a wrapper object are opened first.
    assert best([{"Records": [record, record]}]).source_type == "aws:cloudtrail"
    assert "eventName" in record_names(record) and "userIdentity.arn" in record_names(record)


def test_unknown_shapes_and_odd_input_give_nothing():
    assert recognise([]) == []
    assert recognise([{"a": 1, "b": 2, "c": 3, "d": 4}]) == []
    assert recognise([{"message": "just some words that no parser knows"}]) == [] \
        or recognise([{"message": "just some words that no parser knows"}])[0].score < 1
    assert recognise(["not a dict", None, 5]) == []
    assert best([{"x": {"y": [1, 2]}}]) is None
    json.dumps([candidate.to_dict() for candidate in recognise(
        [{"message": "<34>1 2026-12-20T10:00:00Z host app 1 ID47 - hello"}])])
