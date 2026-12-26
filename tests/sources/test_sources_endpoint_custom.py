"""Endpoint sources (CrowdStrike, SentinelOne), custom sources and the shared helpers."""

import pytest

from trailgrep.core import flatten
from trailgrep.sources import SourceType, get_source, register
from trailgrep.sources import _common as common

fdr = get_source("crowdstrike:fdr")
streams = get_source("crowdstrike:events")
activities = get_source("sentinelone:activities")
threats = get_source("sentinelone:threats")


def flat(source, event):
    return {path: leaves[0] for path, leaves in flatten(source.normalize(event)).items()}


# -- CrowdStrike FDR -----------------------------------------------------------------------


def test_fdr_process_event_has_no_outcome():
    got = flat(fdr, fdr.samples[0])
    assert got["event.action"] == "ProcessRollup2"
    assert "event.outcome" not in got
    assert got["user.name"] == "alice"
    assert got["user.id"] == "S-1-5-21-1111111111-2222222222-3333333333-1105"
    assert got["source.ip"] == "198.51.100.24"  # the sensor's public address
    assert got["resource.type"] == "process"
    assert got["resource.name"].endswith("powershell.exe")


def test_fdr_failed_logon_uses_the_remote_address():
    assert fdr.normalize(fdr.samples[1]) == {
        "event": {"action": "UserLogonFailed2", "outcome": "failure", "provider": "crowdstrike"},
        "user": {"name": "administrator"},
        "source": {"ip": "203.0.113.80"},
        "resource": {"name": "1b2c3d4e5f60718293a4b5c6d7e8f90a", "type": "host"},
        "error": {"code": "3221225578"},
    }


def test_fdr_network_connection_has_both_ends():
    got = flat(fdr, fdr.samples[2])
    assert got["source.ip"] == "10.0.4.17" and got["source.port"] == 51822
    assert got["destination.ip"] == "203.0.113.200" and got["destination.port"] == 443
    assert got["network.transport"] == "tcp"


def test_fdr_dns_request_and_successful_logon():
    dns = flat(fdr, {"event_simpleName": "DnsRequest", "DomainName": "app.example.com.",
                     "aid": "0a1b", "aip": "198.51.100.24"})
    assert dns["dns.question.name"] == "app.example.com"
    assert dns["resource.type"] == "domain"
    logon = flat(fdr, {"event_simpleName": "UserLogon", "UserName": "alice",
                       "aip": "198.51.100.24"})
    assert logon["event.outcome"] == "success" and logon["source.ip"] == "198.51.100.24"


# -- CrowdStrike Event Streams -------------------------------------------------------------


def test_event_streams_auth_events():
    assert streams.normalize(streams.samples[0]) == {
        "event": {"action": "twoFactorAuthenticate", "outcome": "success",
                  "provider": "CrowdStrike Authentication"},
        "user": {"name": "alice@example.com", "id": "alice@example.com",
                 "email": "alice@example.com"},
        "source": {"ip": "198.51.100.24"},
    }
    assert flat(streams, streams.samples[1])["event.outcome"] == "failure"


def test_event_streams_detection_summary():
    got = flat(streams, streams.samples[2])
    assert got == {"event.action": "DetectionSummaryEvent", "event.provider": "crowdstrike",
                   "user.name": "alice", "resource.name": "LAPTOP-EXAMPLE01",
                   "resource.type": "host"}


# -- SentinelOne ---------------------------------------------------------------------------


def test_sentinelone_activity_login_and_failure():
    assert activities.normalize(activities.samples[0]) == {
        "event": {"action": "27", "outcome": "unknown", "provider": "sentinelone"},
        "user": {"name": "Alice Example", "id": "1800000000000000001"},
        "source": {"ip": "198.51.100.24"},
    }
    failed = flat(activities, activities.samples[1])
    assert failed["event.outcome"] == "failure"
    assert failed["user.email"] == "bob@example.com"
    assert "failed to log in" in failed["error.message"]


def test_sentinelone_activity_on_an_agent():
    got = flat(activities, activities.samples[2])
    assert got["resource.name"] == "LAPTOP-EXAMPLE01" and got["resource.type"] == "agent"
    site_only = flat(activities, {"activityType": 5020, "siteName": "Dublin office"})
    assert site_only["resource.name"] == "Dublin office" and site_only["resource.type"] == "site"


def test_sentinelone_threat():
    assert threats.normalize(threats.samples[0]) == {
        "event": {"action": "Malware", "provider": "sentinelone"},
        "user": {"name": "EXAMPLE\\alice"},
        "source": {"ip": "198.51.100.24"},
        "resource": {"name": threats.samples[0]["threatInfo"]["filePath"], "type": "file"},
    }


def test_sentinelone_threat_without_file_falls_back_to_the_agent():
    event = {"agentDetectionInfo": {"agentIpV4": "10.0.4.17"},
             "agentRealtimeInfo": {"agentComputerName": "LAPTOP-EXAMPLE01"}, "threatInfo": {}}
    got = flat(threats, event)
    assert got == {"event.action": "threat", "event.provider": "sentinelone",
                   "source.ip": "10.0.4.17", "resource.name": "LAPTOP-EXAMPLE01",
                   "resource.type": "agent"}


# -- custom sources ------------------------------------------------------------------------


@pytest.mark.parametrize("source_id,fmt,connection", [
    ("custom:json", "jsonl", ("s3", "push")),
    ("custom:csv", "csv", ("s3",)),
    ("custom:text", "text", ("s3",)),
])
def test_custom_sources(source_id, fmt, connection):
    source = get_source(source_id)
    assert source.normalize is None
    assert source.default_format == fmt
    assert source.connection == connection
    assert source.key_regex is None
    assert source.default_compression == "auto"


def test_custom_csv_samples_are_all_strings_and_text_samples_are_lines():
    for sample in get_source("custom:csv").samples:
        assert all(isinstance(value, str) for value in sample.values())
    for sample in get_source("custom:text").samples:
        assert list(sample) == ["message"]


def test_registering_a_source_twice_is_rejected():
    clone = SourceType(id="custom:json", title="x", category="custom", connection=("s3",))
    with pytest.raises(ValueError):
        register(clone)


# -- shared helpers ------------------------------------------------------------------------


def test_dig():
    data = {"a": {"b": [{"c": 1}, {"c": 2}]}, "n": None}
    assert common.dig(data, "a", "b", 1, "c") == 2
    assert common.dig(data, "a", "b", -1, "c") == 2
    assert common.dig(data, "a", "b", 5, "c") is None
    assert common.dig(data, "a", "x", "c") is None
    assert common.dig(data, "n", "x") is None
    assert common.dig("text", "a") is None
    assert common.dig([1, 2], "a") is None
    assert common.dig(data, "a", 0) is None  # an index into an object


@pytest.mark.parametrize("value,expected", [
    ("  x ", "x"), ("", None), ("   ", None), (0, "0"), (12, "12"), (3.0, "3"), (2.5, "2.5"),
    (True, None), (None, None), ([], None), ({}, None), (float("nan"), None),
    (float("inf"), None),
])
def test_text(value, expected):
    assert common.text(value) == expected


def test_first_skips_unusable_values():
    assert common.first(None, "", [], {"a": 1}, True, " b ") == "b"
    assert common.first() is None


@pytest.mark.parametrize("value,expected", [
    ("198.51.100.7", "198.51.100.7"), (" 198.51.100.7 ", "198.51.100.7"),
    ("198.51.100.7:443", "198.51.100.7"), ("[2001:db8::1]:443", "2001:db8::1"),
    ("2001:DB8:0:0::1", "2001:db8::1"), ("AWS Internal", None), ("private", None),
    ("cloudtrail.amazonaws.com", None), ("999.1.1.1", None), ("", None), (None, None),
    (3232235777, None), (["198.51.100.7"], None),
])
def test_ip(value, expected):
    assert common.ip(value) == expected


@pytest.mark.parametrize("value,expected", [
    ("a@example.com", "a@example.com"), ("not-an-email", None), ("a@b", None),
    ("a b@example.com", None), (None, None), (5, None),
])
def test_email(value, expected):
    assert common.email(value) == expected


@pytest.mark.parametrize("value,expected", [
    (443, 443), ("443", 443), (" 22 ", 22), (22.0, 22), (22.5, None), ("x", None), (True, None),
    (None, None), ("9" * 40, None), (float("nan"), None),
])
def test_integer(value, expected):
    assert common.integer(value) == expected


def test_small_mappers():
    assert common.country("ie") == "IE" and common.country("Ireland") is None
    assert common.outcome(True) == "success" and common.outcome(False) == "failure"
    assert common.outcome(None) == "unknown"
    assert common.status_outcome(200) == "success" and common.status_outcome("404") == "failure"
    assert common.status_outcome(None) is None
    assert common.protocol_name(6) == "tcp" and common.protocol_name("17") == "udp"
    assert common.protocol_name("TCP") == "tcp" and common.protocol_name(None) is None
    assert common.dns_name("example.com.") == "example.com" and common.dns_name(".") == "."
    assert common.as_dict([1]) == {} and common.as_list({"a": 1}) == []


def test_ecs_builder_nests_and_drops_empty_values():
    assert common.ecs({"event.action": "x", "user.name": None, "user.target.name": "t",
                       "source.port": 0, "error.code": ""}) == {
        "event": {"action": "x"}, "user": {"target": {"name": "t"}}, "source": {"port": 0}}
    assert common.ecs({}) == {}


def test_safe_wrapper():
    @common.safe
    def broken(event):
        raise KeyError("boom")

    @common.safe
    def wrong_type(event):
        return ["not", "a", "dict"]

    assert broken({"a": 1}) == {}
    assert wrong_type({"a": 1}) == {}
    assert broken("not a dict") == {}
    assert broken.__wrapped__.__name__ == "broken"


def test_spec_field_list_matches_the_event_model():
    # docs/spec/event-model.md, section 4.
    assert common.SPEC_FIELDS == {
        "event.action", "event.outcome", "event.provider", "user.name", "user.id",
        "user.email", "user.target.name", "source.ip", "source.geo.country_iso_code",
        "user_agent.original", "cloud.provider", "cloud.account.id", "cloud.region",
        "resource.name", "resource.type", "error.code", "error.message",
    }
    assert not common.SPEC_FIELDS & common.NETWORK_FIELDS
