"""Discovery and preview recognise logs by content when their file names are unusual."""

import gzip
import json

from trailgrep.connections.discover import discover, keys_pattern, sniff
from trailgrep.objstore import LocalStore


def cloudtrail_event(number):
    return {"eventVersion": "1.08", "eventTime": "2026-12-20T10:00:%02dZ" % number,
            "eventSource": "s3.amazonaws.com", "eventName": "GetObject",
            "awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.7",
            "userAgent": "aws-cli/2.15", "eventID": "id-%d" % number,
            "eventType": "AwsApiCall", "recipientAccountId": "111122223333",
            "requestParameters": {"bucketName": "example"}, "responseElements": None,
            "readOnly": True, "managementEvent": False,
            "userIdentity": {"type": "IAMUser", "accountId": "111122223333",
                             "arn": "arn:aws:iam::111122223333:user/alice",
                             "userName": "alice", "principalId": "AIDAEXAMPLE",
                             "accessKeyId": "AKIAEXAMPLE"}}


def write_export(tmp_path, count=3):
    folder = tmp_path / "exports" / "trail"
    folder.mkdir(parents=True)
    for number in range(count):
        body = json.dumps({"Records": [cloudtrail_event(n) for n in range(4)]}).encode("utf-8")
        (folder / ("dump%02d.json.gz" % number)).write_bytes(gzip.compress(body))
    return LocalStore(str(tmp_path))


def test_discovery_recognises_cloudtrail_under_other_file_names(tmp_path):
    store = write_export(tmp_path)
    found = discover(store, "exports/")
    first = found["suggestions"][0]
    assert first["source_type"] == "aws:cloudtrail"
    assert first["confidence"] == "content" and first["score"] >= 0.5
    assert first["key_regex"] == r"\.json\.gz$" and first["matched"] == 3
    assert "field names" in first["evidence"]
    assert found["scanned"]["objects_opened"] == 1
    # The plain guess by file ending is still offered, after the content match.
    assert [item["confidence"] for item in found["suggestions"]][-1] == "guess"


def test_sniff_and_keys_pattern_are_safe_on_odd_input(tmp_path):
    (tmp_path / "noise.bin").write_bytes(b"\x00\x01\x02" * 100)
    store = LocalStore(str(tmp_path))
    assert sniff(store, "noise.bin") == []
    assert sniff(store, "missing.json") == []
    assert keys_pattern([]) == ".*"
    assert keys_pattern(["a/one.log", "b/two.log"]) == r"\.log$"
    assert keys_pattern(["a/one.log", "b/two.json"]) == ".*"
    assert keys_pattern(["a/x.json.gz", "a/y.json.gz"]) == r"\.json\.gz$"
