"""Generated events have the shape of the real vendor logs and only fake identities."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter

import pytest

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CT_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
OKTA_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}")
IDENTITY_TYPES = {
    "AssumedRole",
    "IAMUser",
    "AWSService",
    "AWSAccount",
    "Root",
    "SAMLUser",
    "Unknown",
    "IdentityCenterUser",
    "FederatedUser",
    "WebIdentityUser",
}
EVENT_TYPES = {"AwsApiCall", "AwsServiceEvent", "AwsConsoleSignIn", "AwsConsoleAction"}
OKTA_RESULTS = {"SUCCESS", "FAILURE", "SKIPPED", "ALLOW", "DENY", "CHALLENGE", "UNKNOWN"}
OKTA_SEVERITIES = {"DEBUG", "INFO", "WARN", "ERROR"}
ACCOUNTS = {
    "111122223333",
    "444455556666",
    "777788889999",
    "222233334444",
    "555566667777",
    "888899990000",
    "333344445555",
    "666677778888",
}
FAKE_NETWORKS = [
    ipaddress.ip_network(text)
    for text in (
        "203.0.113.0/24",
        "198.51.100.0/24",
        "192.0.2.0/24",  # documentation ranges
        "198.18.0.0/15",  # benchmarking range
        "100.64.0.0/10",  # carrier-grade NAT range
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",  # private ranges
    )
]


def is_fake_address(text):
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(address in network for network in FAKE_NETWORKS)


def test_cloudtrail_records_have_the_required_fields(dataset, events):
    start, end = (
        dataset["answer_key"]["time_range"]["start"],
        dataset["answer_key"]["time_range"]["end"],
    )
    for path, record in events["aws:cloudtrail"]:
        _logs, account, _trail, region = path.split("/")[:4]
        assert record["eventVersion"] in ("1.08", "1.09", "1.10", "1.11")
        assert record["userIdentity"]["type"] in IDENTITY_TYPES
        assert CT_TIME.match(record["eventTime"]) and start <= record["eventTime"] < end
        assert record["eventSource"].endswith(".amazonaws.com")
        assert re.match(r"^[A-Za-z0-9]+$", record["eventName"])
        assert record["awsRegion"] == region
        assert record["recipientAccountId"] == account and account in ACCOUNTS
        assert isinstance(record["sourceIPAddress"], str) and record["sourceIPAddress"]
        assert isinstance(record["userAgent"], str) and record["userAgent"]
        assert UUID.match(record["eventID"]) and UUID.match(record["requestID"])
        assert record["eventType"] in EVENT_TYPES
        assert record["eventCategory"] in ("Management", "Data")
        assert isinstance(record["readOnly"], bool) and isinstance(record["managementEvent"], bool)
        assert "requestParameters" in record and "responseElements" in record
        if "errorCode" in record:
            assert record["errorCode"] and isinstance(record.get("errorMessage", ""), str)


def test_okta_events_have_the_required_fields(dataset, events):
    start, end = (
        dataset["answer_key"]["time_range"]["start"],
        dataset["answer_key"]["time_range"]["end"],
    )
    for _path, event in events["okta:system"]:
        assert UUID.match(event["uuid"])
        assert OKTA_TIME.match(event["published"]) and start <= event["published"] < end
        assert re.match(r"^[a-z_]+(\.[a-z_0-9]+)+$", event["eventType"])
        assert event["version"] == "0" and event["severity"] in OKTA_SEVERITIES
        assert isinstance(event["displayMessage"], str) and event["displayMessage"]
        assert set(("id", "type", "alternateId", "displayName")) <= set(event["actor"])
        assert event["outcome"]["result"] in OKTA_RESULTS and "reason" in event["outcome"]
        assert set(("userAgent", "ipAddress", "geographicalContext", "zone", "device")) <= set(
            event["client"]
        )
        assert set(("type", "id")) <= set(event["transaction"])
        assert "debugData" in event["debugContext"]
        assert "externalSessionId" in event["authenticationContext"]
        assert "securityContext" in event and "ipChain" in event["request"]
        assert event["target"] is None or all(
            set(("id", "type", "alternateId", "displayName")) <= set(item)
            for item in event["target"]
        )


def test_github_events_have_the_required_fields(dataset, events):
    time_range = dataset["answer_key"]["time_range"]
    for _path, event in events["github:audit"]:
        assert isinstance(event["@timestamp"], int)
        assert (
            time_range["start_epoch"] * 1000 <= event["@timestamp"] < time_range["end_epoch"] * 1000
        )
        assert isinstance(event["_document_id"], str) and len(event["_document_id"]) >= 16
        assert re.match(r"^[a-z_]+(\.[a-z_]+)+$", event["action"])
        assert isinstance(event["actor"], str) and event["actor"]
        assert event["org"] == "example-corp"
        assert isinstance(event.get("actor_is_bot"), bool)
        if "repo" in event:
            assert event["repo"].startswith("example-corp/")


def test_events_are_in_time_order_inside_each_file(events):
    fields = {
        "aws:cloudtrail": "eventTime",
        "okta:system": "published",
        "github:audit": "@timestamp",
    }
    for source, field in fields.items():
        last = {}
        for path, event in events[source]:
            assert path not in last or last[path] <= event[field], path
            last[path] = event[field]


def test_event_ids_are_unique(events):
    fields = {"aws:cloudtrail": "eventID", "okta:system": "uuid", "github:audit": "_document_id"}
    for source, field in fields.items():
        ids = [event[field] for _path, event in events[source]]
        assert len(ids) == len(set(ids)), source


def test_only_fake_identities_and_addresses(events):
    for source in events:
        for _path, event in events[source]:
            for email in EMAIL.findall(str(event)):
                # `system@okta.com` is the name Okta itself gives its system actor.
                assert email.endswith("@example.com") or email == "system@okta.com", email
    for _path, record in events["aws:cloudtrail"]:
        address = record["sourceIPAddress"]
        assert (
            is_fake_address(address)
            or address.endswith(".amazonaws.com")
            or address == "AWS Internal"
        ), address
        assert record["userIdentity"].get("accountId", "111122223333") in ACCOUNTS | {
            "ANONYMOUS_PRINCIPAL"
        }
    for _path, event in events["okta:system"]:
        address = event["client"]["ipAddress"]
        assert address is None or is_fake_address(address), address
    for _path, event in events["github:audit"]:
        assert "actor_ip" not in event or is_fake_address(event["actor_ip"]), event["actor_ip"]


def test_entities_and_event_names_vary_widely(events):
    cloudtrail = [event for _path, event in events["aws:cloudtrail"]]
    names = Counter(event["eventName"] for event in cloudtrail)
    assert len(names) > 300
    assert names.most_common(1)[0][1] < 0.25 * len(cloudtrail)  # no single name dominates
    assert sum(1 for count in names.values() if count <= 2) > 50  # and there is a long tail
    assert len(set(event["sourceIPAddress"] for event in cloudtrail)) > 100
    assert len(set(event["userIdentity"].get("arn") for event in cloudtrail)) > 200
    assert len(set(event["userAgent"] for event in cloudtrail)) > 100
    assert len(set(event["userIdentity"]["type"] for event in cloudtrail)) >= 5
    okta = [event for _path, event in events["okta:system"]]
    assert len(set(event["eventType"] for event in okta)) > 25
    assert len(set(event["actor"]["alternateId"] for event in okta)) > 100
    github = [event for _path, event in events["github:audit"]]
    assert len(set(event["action"] for event in github)) > 25
    assert len(set(event.get("repo") for event in github)) > 50


def test_share_of_errors_is_realistic(events):
    cloudtrail = [event for _path, event in events["aws:cloudtrail"]]
    errors = sum(1 for event in cloudtrail if event.get("errorCode"))
    assert 0.01 < errors / float(len(cloudtrail)) < 0.08
    okta = [event for _path, event in events["okta:system"]]
    failures = sum(1 for event in okta if event["outcome"]["result"] == "FAILURE")
    assert 0.003 < failures / float(len(okta)) < 0.15


def test_activity_follows_working_hours(events):
    # People work by day in their own time zone, so the quietest hours of the (UTC) day
    # must be clearly quieter than the busiest ones.
    hours = Counter(event["published"][11:13] for _path, event in events["okta:system"])
    counts = sorted(hours.get("%02d" % hour, 0) for hour in range(24))
    assert sum(counts[-6:]) > 2 * sum(counts[:6])


def test_ingest_pipeline_reads_every_generated_file(dataset):
    pytest.importorskip("trailgrep.ingest")
    from trailgrep.ingest import ObjectStats, compile_rule, process_object
    from trailgrep.objstore import LocalStore

    from bench.harness import trailgrep_api

    store = LocalStore(dataset["root"])
    counted = Counter()
    for rule in trailgrep_api.index_rules("bench"):
        plan = compile_rule(rule)
        for info in store.list(rule.prefix):
            assert plan.matches(info.key), info.key
            stats = ObjectStats()
            for event in process_object(store, info, plan, stats=stats):
                counted[event["_type"]] += 1
                assert event["_file"] == info.key and len(event["_id"]) == 16
                assert event["ecs"]["event"]["action"]
            assert (stats.bad_records, stats.time_fallbacks, stats.step_errors) == (0, 0, 0), (
                info.key
            )
    by_type = dataset["manifest"]["by_type"]
    assert dict(counted) == dict((source, by_type[source]["events"]) for source in by_type)
