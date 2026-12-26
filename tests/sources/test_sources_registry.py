"""Checks that hold for every source type: definition, samples, timestamps and safety."""

import copy
import ipaddress
import json
import re

import pytest

from trailgrep.core import TimeError, flatten, parse_time
from trailgrep.sources import CATEGORIES, CONNECTIONS, get_source, list_sources, source_records
from trailgrep.sources._common import ALLOWED_FIELDS, ENTITY_FIELDS, NETWORK_FIELDS, SPEC_FIELDS

# The first catalogue. Every sample of these sources is dated 2026-12-20.
EXPECTED_IDS = [
    "1password:events", "atlassian:audit", "auth0:logs", "aws:cloudtrail", "aws:guardduty",
    "aws:route53resolver", "aws:vpcflow", "aws:waf", "azure:activity", "cloudflare:dns",
    "cloudflare:http", "crowdstrike:events", "crowdstrike:fdr", "custom:csv", "custom:json",
    "custom:text", "duo:admin", "duo:auth", "gcp:audit", "github:audit", "google:workspace",
    "k8s:audit", "okta:system", "sentinelone:activities", "sentinelone:threats", "slack:audit",
]
# Sources read from files and log forwarders, added with the second catalogue. Their
# samples come from vendor documentation where it prints one, so the dates differ.
FILE_IDS = [
    "apache:access", "aws:alb", "aws:cloudfront", "aws:cloudwatch", "aws:config", "aws:ecs",
    "aws:eksaudit", "aws:lambda", "aws:rdsaudit", "aws:s3access", "aws:securityhub",
    "aws:tgwflow", "azure:signin", "falco:alerts", "fastly:http", "gcp:vpcflow",
    "linux:auditd", "nginx:access", "osquery:results", "ossec:alerts", "suricata:eve",
    "syslog:rfc3164", "syslog:rfc5424", "teleport:audit", "wazuh:alerts", "windows:defender",
    "windows:security", "windows:sysmon", "zeek:conn", "zeek:dns", "zeek:http", "zeek:notice",
    "zeek:ssl",
]
# Sources whose records are observations, with nothing that succeeds or fails.
NO_OUTCOME = frozenset((
    "sentinelone:threats", "aws:config", "aws:ecs", "gcp:vpcflow", "osquery:results",
    "zeek:notice", "wiz:issues"))
FORMATS = ("jsonl", "json_array", "json_concat", "cloudtrail", "csv", "text", "parquet", "auto")
COMPRESSIONS = ("none", "gzip", "zstd", "auto")
OUTCOMES = ("success", "failure", "unknown")
# Address ranges reserved for documentation (RFC 5737 and RFC 3849), and the shared
# address space of RFC 6598, which is not routed on the internet and is where overlay
# networks such as Tailscale number their nodes.
DOC_NETWORKS = [ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "100.64.0.0/10")]

SOURCES = list_sources()
NORMALIZED = [source for source in SOURCES if source.normalize is not None]
TIMED = [source for source in SOURCES if source.timestamp_paths]

# Values of the wrong type or shape, swapped into every position of every sample.
JUNK = [None, "", "x", 0, -7, 1.5, float("nan"), float("inf"), True, [], ["a", None], {},
        {"k": "v"}, [{"k": 1}], "9" * 300]


def ids(sources):
    return [source.id for source in sources]


def walk(node, path=()):
    """Yield the path of every value inside nested dicts and lists."""
    items = node.items() if isinstance(node, dict) else enumerate(node)
    for key, child in items:
        yield path + (key,)
        if isinstance(child, (dict, list)):
            for found in walk(child, path + (key,)):
                yield found


def parent_of(node, path):
    for key in path[:-1]:
        node = node[key]
    return node


def test_every_planned_source_is_registered():
    # Other packages may register more sources, so this is a subset check.
    registered = ids(SOURCES)
    assert registered == sorted(set(registered))
    assert not set(EXPECTED_IDS) & set(FILE_IDS)
    assert set(EXPECTED_IDS) | set(FILE_IDS) <= set(registered)
    assert get_source("aws:cloudtrail").title == "AWS CloudTrail"
    assert get_source("no:such") is None


@pytest.mark.parametrize("source", SOURCES, ids=ids(SOURCES))
def test_every_source_has_samples_setup_category_and_normalizer(source):
    assert source.samples, "no samples"
    assert source.setup.strip(), "no setup text"
    assert source.category in CATEGORIES
    if source.category == "custom":
        assert source.normalize is None  # the user maps custom sources, not Trailgrep
    else:
        assert callable(source.normalize)
    # The optional hooks have the documented types.
    assert source.parse_line is None or callable(source.parse_line)
    assert source.line_parser is None or callable(source.line_parser())
    assert isinstance(source.unwrap, tuple)
    assert all(isinstance(key, str) and key for key in source.unwrap)


@pytest.mark.parametrize("source", SOURCES, ids=ids(SOURCES))
def test_definition_is_complete(source):
    assert re.match(r"^[a-z0-9]+:[a-z0-9]+$", source.id)
    assert source.title
    assert source.category in CATEGORIES
    assert source.connection and all(kind in CONNECTIONS for kind in source.connection)
    assert source.default_format in FORMATS
    assert source.default_compression in COMPRESSIONS
    assert isinstance(source.timestamp_paths, tuple)
    # Setup is Markdown with numbered steps.
    assert re.search(r"(?m)^1\. ", source.setup) and re.search(r"(?m)^2\. ", source.setup)
    assert len(source.samples) >= 2
    for sample in source.samples:
        assert isinstance(sample, dict) and sample
        json.dumps(sample)  # samples must be plain JSON


@pytest.mark.parametrize("source", SOURCES, ids=ids(SOURCES))
def test_custom_sources_have_no_normalizer(source):
    assert (source.normalize is None) == source.id.startswith("custom:")
    assert (source.category == "custom") == source.id.startswith("custom:")


@pytest.mark.parametrize("source", SOURCES, ids=ids(SOURCES))
def test_samples_use_only_fake_addresses_and_accounts(source):
    text = json.dumps(source.samples)
    for sample in source.samples:
        for path, leaves in flatten(sample).items():
            if "version" in path.lower():
                continue  # "131.0.0.0" is a browser version, not an address
            for leaf in leaves:
                try:
                    address = ipaddress.ip_address(str(leaf))
                except ValueError:
                    continue
                assert address.is_private or any(address in net for net in DOC_NETWORKS), leaf
    for domain in re.findall(r"@([A-Za-z0-9.-]+\.[a-z]{2,})", text):
        assert domain.endswith(("example.com", "example.org", "example.net",
                                ".iam.gserviceaccount.com")), domain
    if source.id.startswith("aws:"):
        for account in re.findall(r"\b\d{12}\b", text):
            assert account == "111122223333", account


@pytest.mark.parametrize("source", TIMED, ids=ids(TIMED))
def test_every_sample_has_a_parseable_timestamp(source):
    for sample in source.samples:
        # Text lines are split, and wrapped batches unrolled, before timestamping.
        records = list(source_records(source, [copy.deepcopy(sample)]))
        assert len(records) == 1, "a sample is one event"
        flat = flatten(records[0])
        values = [flat[path][0] for path in source.timestamp_paths if path in flat]
        assert values, "no timestamp path of %s found in sample" % source.id
        when = parse_time(values[0])
        if source.id in FILE_IDS:
            assert 2000 <= when.year <= 2026  # vendor examples keep their own dates
        else:
            assert when.year == 2026 and when.month == 12 and when.day == 20


@pytest.mark.parametrize("source", NORMALIZED, ids=ids(NORMALIZED))
def test_normalize_samples_gives_only_known_fields(source):
    results = []
    for sample in source.samples:
        before = copy.deepcopy(sample)
        ecs = source.normalize(sample)
        assert sample == before, "normalize must not change its input"
        assert isinstance(ecs, dict) and ecs
        json.dumps(ecs)
        flat = flatten(ecs)
        assert set(flat) <= ALLOWED_FIELDS, set(flat) - ALLOWED_FIELDS
        assert "event.provider" in flat
        for path, leaves in flat.items():
            # One value per field, except the list of every address an event names.
            assert len(leaves) == 1 or path == "related.ip", path
            assert isinstance(leaves[0], (str, int)), path
            assert not isinstance(leaves[0], bool)
        if "event.outcome" in flat:
            assert flat["event.outcome"][0] in OUTCOMES
        if "source.geo.country_iso_code" in flat:
            assert re.match(r"^[A-Z]{2}$", flat["source.geo.country_iso_code"][0])
        results.append(json.dumps(ecs, sort_keys=True))
    # The samples show different cases, not the same event twice.
    assert len(set(results)) == len(results)


@pytest.mark.parametrize("source", NORMALIZED, ids=ids(NORMALIZED))
def test_samples_include_a_failure_or_unusual_case(source):
    outcomes = {flatten(source.normalize(sample)).get("event.outcome", [None])[0]
                for sample in source.samples}
    if source.id in NO_OUTCOME:
        assert outcomes == {None}  # a detection or a measurement has no outcome
    else:
        assert outcomes & {"failure", "unknown"}, outcomes


@pytest.mark.parametrize("source", NORMALIZED, ids=ids(NORMALIZED))
@pytest.mark.parametrize("value", [None, "", "text", 5, 1.5, True, [], [1, 2], ["a"], b"bytes"])
def test_normalize_returns_empty_for_non_objects(source, value):
    assert source.normalize(value) == {}


@pytest.mark.parametrize("source", NORMALIZED, ids=ids(NORMALIZED))
def test_normalize_accepts_empty_and_unrelated_objects(source):
    raw = source.normalize.__wrapped__
    for event in ({}, {"unrelated": 1}, {"a": {"b": [1, {"c": None}]}}, {"": ""}, {1: 2}):
        assert isinstance(raw(event), dict)
        assert isinstance(source.normalize(event), dict)


@pytest.mark.parametrize("source", NORMALIZED, ids=ids(NORMALIZED))
def test_normalize_never_raises_on_malformed_samples(source):
    """Swap every value of every sample for junk, and drop every key, one at a time.

    The undecorated function is called so that the test proves the mapping itself is
    defensive, not only that the `safe` wrapper catches exceptions.
    """
    raw = source.normalize.__wrapped__
    for sample in source.samples:
        event = copy.deepcopy(sample)
        for path in list(walk(event)):
            parent = parent_of(event, path)
            original = parent[path[-1]]
            for junk in JUNK:
                parent[path[-1]] = junk
                assert isinstance(raw(event), dict)
            if isinstance(parent, dict):
                del parent[path[-1]]
                assert isinstance(raw(event), dict)
            parent[path[-1]] = original
        assert event == sample


@pytest.mark.parametrize("source", NORMALIZED, ids=ids(NORMALIZED))
def test_safe_wrapper_swallows_unexpected_errors(source):
    class Explodes(dict):
        def get(self, *args):
            raise RuntimeError("boom")

        def __getitem__(self, key):
            raise RuntimeError("boom")

        def __contains__(self, key):
            raise RuntimeError("boom")

    assert source.normalize(Explodes(a=1)) == {}


CLOUDTRAIL_KEY = ("AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/"
                  "111122223333_CloudTrail_us-east-1_20261220T1000Z_AbCdEf123456.json.gz")


def test_key_regexes_match_vendor_layouts():
    cases = {
        "aws:cloudtrail": (
            ["AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/"
             "111122223333_CloudTrail_us-east-1_20261220T1000Z_AbCdEf123456.json.gz",
             "trail/AWSLogs/o-exampleorg1/111122223333/CloudTrail/eu-west-1/2026/12/20/x.json.gz"],
            ["AWSLogs/111122223333/CloudTrail-Digest/us-east-1/2026/12/20/x.json.gz",
             "AWSLogs/111122223333/CloudTrail-Insight/us-east-1/2026/12/20/x.json.gz",
             "AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/20/x.log.gz"],
        ),
        "aws:vpcflow": (
            ["AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/20/"
             "111122223333_vpcflowlogs_us-east-1_fl-0a1b2c3d4e5f60718_20261220T1000Z_0a1b2c3d"
             ".log.gz"],
            ["AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/x.json.gz",
             "AWSLogs/111122223333/vpcdnsquerylogs/vpc-0a1b/2026/12/20/x.log.gz"],
        ),
        "aws:guardduty": (
            ["AWSLogs/111122223333/GuardDuty/eu-west-1/2026/12/20/0a1b2c3d-4e5f.jsonl.gz"],
            ["AWSLogs/111122223333/GuardDuty/eu-west-1/2026/12/20/readme.txt"],
        ),
        "aws:waf": (
            ["AWSLogs/111122223333/WAFLogs/eu-west-1/example-web-acl/2026/12/20/10/05/"
             "111122223333_waflogs_eu-west-1_example-web-acl_20261220T1005Z_0a1b2c3d.log.gz"],
            ["AWSLogs/111122223333/vpcflowlogs/eu-west-1/2026/12/20/x.log.gz"],
        ),
        "aws:route53resolver": (
            ["AWSLogs/111122223333/vpcdnsquerylogs/vpc-0a1b2c3d4e5f60718/2026/12/20/"
             "vpc-0a1b2c3d4e5f60718_vpcdnsquerylogs_111122223333_20261220T1040Z_0a1b2c3d.log.gz"],
            ["AWSLogs/111122223333/vpcflowlogs/eu-west-1/2026/12/20/x.log.gz"],
        ),
        "github:audit": (
            ["github/audit/2026/12/20/10/05/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d.json.gz"],
            ["github/audit/2026/12/20/readme.json.gz"],
        ),
        "gcp:audit": (
            ["cloudaudit.googleapis.com/activity/2026/12/20/10:00:00_10:59:59_S0.json"],
            ["compute.googleapis.com/activity_log/2026/12/20/10:00:00_10:59:59_S0.json"],
        ),
        "azure:activity": (
            ["insights-activity-logs/resourceId=/SUBSCRIPTIONS/0000/y=2026/m=12/d=20/h=10/m=00/"
             "PT1H.json"],
            ["insights-logs-auditlogs/tenantId=0000/y=2026/m=12/d=20/h=10/m=00/PT1H.json"],
        ),
        "cloudflare:http": (
            ["http/20261220/20261220T102000Z_20261220T102100Z_a1b2c3d4.log.gz"],
            ["http/20261220/ownership-challenge-a1b2c3d4.txt"],
        ),
        "cloudflare:dns": (
            ["dns/20261220/20261220T102000Z_20261220T102100Z_a1b2c3d4.log.gz"],
            ["dns/20261220/ownership-challenge-a1b2c3d4.txt"],
        ),
        "crowdstrike:fdr": (
            ["data/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/part-00000.gz"],
            ["data/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/_SUCCESS",
             "fdrv2/aidmaster/part-00000.gz"],
        ),
        "aws:tgwflow": (
            ["AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/20/"
             "111122223333_vpcflowlogs_us-east-1_fl-0a1b2c3d4e5f60718_20261220T1000Z_0a1b2c3d"
             ".log.gz"],
            [CLOUDTRAIL_KEY, "AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/20/x.txt"],
        ),
        "aws:s3access": (
            ["logs/2026-12-20-10-05-31-0A1B2C3D4E5F6071",
             "logs/111122223333/us-east-1/example-bucket/2026/12/20/"
             "2026-12-20-10-05-31-0A1B2C3D4E5F6071"],
            ["logs/2026-12-20-10-05-31-0A1B2C3D4E5F6071.gz", "logs/readme.txt", CLOUDTRAIL_KEY],
        ),
        "aws:alb": (
            ["AWSLogs/111122223333/elasticloadbalancing/us-east-2/2026/12/20/"
             "111122223333_elasticloadbalancing_us-east-2_app.my-loadbalancer.1234567890abcdef"
             "_20261220T2340Z_172.160.001.192_20sg8hgm.log.gz"],
            ["AWSLogs/111122223333/elasticloadbalancing/us-east-2/2026/12/20/"
             "111122223333_elasticloadbalancing_us-east-2_net.my-nlb.1234567890abcdef"
             "_20261220T2340Z_0a1b2c3d.log.gz",
             "AWSLogs/111122223333/ELBAccessLogTestFile", CLOUDTRAIL_KEY],
        ),
        "aws:cloudfront": (
            ["example-prefix/EMLARXS9EXAMPLE.2019-11-14-20.RT4KCN4SGK9.gz",
             "E2EXAMPLE1ABCD.2026-12-20-10.0a1b2c3d.gz"],
            ["example-prefix/EMLARXS9EXAMPLE.2019-11-14-20.RT4KCN4SGK9.txt",
             "example-prefix/readme.2019-11-14-20.RT4KCN4SGK9.gz", CLOUDTRAIL_KEY],
        ),
        "aws:config": (
            ["AWSLogs/111122223333/Config/us-east-1/2026/12/20/ConfigHistory/111122223333_Config"
             "_us-east-1_ConfigHistory_AWS::EC2::SecurityGroup_20261220T101500Z_20261220T101500Z"
             "_1.json.gz",
             "cfg/AWSLogs/111122223333/Config/us-east-1/2026/12/20/ConfigSnapshot/111122223333"
             "_Config_us-east-1_ConfigSnapshot_20261220T101500Z_0a1b2c3d.json.gz"],
            ["AWSLogs/111122223333/Config/ConfigWritabilityCheckFile", CLOUDTRAIL_KEY],
        ),
        "gcp:vpcflow": (
            ["compute.googleapis.com/vpc_flows/2026/12/20/10:00:00_10:59:59_S0.json"],
            ["cloudaudit.googleapis.com/activity/2026/12/20/10:00:00_10:59:59_S0.json",
             "compute.googleapis.com/firewall/2026/12/20/10:00:00_10:59:59_S0.json"],
        ),
        "azure:signin": (
            ["insights-logs-signinlogs/tenantId=0000/y=2026/m=12/d=20/h=10/m=00/PT1H.json",
             "insights-logs-noninteractiveusersigninlogs/tenantId=0000/y=2026/m=12/d=20/h=10/"
             "m=00/PT1H.json",
             "insights-logs-serviceprincipalsigninlogs/tenantId=0000/y=2026/m=12/d=20/h=10/"
             "m=00/PT1H.json"],
            ["insights-logs-auditlogs/tenantId=0000/y=2026/m=12/d=20/h=10/m=00/PT1H.json",
             "insights-activity-logs/resourceId=/SUBSCRIPTIONS/0000/y=2026/m=12/d=20/h=10/m=00/"
             "PT1H.json"],
        ),
    }
    # Every source that reads CloudWatch Logs through Firehose shares Firehose's layout.
    for source_id in ("aws:cloudwatch", "aws:ecs", "aws:eksaudit", "aws:lambda", "aws:rdsaudit"):
        cases[source_id] = (
            ["cloudwatch/2026/12/20/10/trailgrep-cwl-1-2026-12-20-10-05-31-"
             "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
             "2026/12/20/10/trailgrep-cwl-12-2026-12-20-10-05-31-"
             "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d.gz"],
            ["cloudwatch/2026/12/20/10/manifest.json", CLOUDTRAIL_KEY,
             "cloudwatch/processing-failed/2026/12/20/10/readme"],
        )
    # Zeek keeps every log of an hour in one folder; the file name says which log it is.
    for path in ("conn", "dns", "http", "ssl", "notice"):
        other = "dns" if path == "conn" else "conn"
        cases["zeek:" + path] = (
            ["zeek/2026-12-20/%s.10:00:00-11:00:00.log.gz" % path, "%s.log" % path,
             "zeek/current/%s.log" % path, "zeek/2026-12-20/%s.10:00:00-11:00:00.log.zst" % path],
            ["zeek/2026-12-20/%s.10:00:00-11:00:00.log.gz" % other,
             "zeek/2026-12-20/%s-summary.10:00:00-11:00:00.log.gz" % path,
             "zeek/2026-12-20/x%s.log" % path, "zeek/2026-12-20/%s.log.bak" % path],
        )
    with_regex = {source.id for source in SOURCES if source.key_regex}
    assert with_regex & (set(EXPECTED_IDS) | set(FILE_IDS)) == set(cases)
    for source_id, (matching, other) in cases.items():
        pattern = re.compile(get_source(source_id).key_regex)
        for key in matching:
            assert pattern.search(key), (source_id, key)
        for key in other:
            assert not pattern.search(key), (source_id, key)


def test_bad_timestamps_in_samples_are_not_required_by_normalize():
    # normalize does not read the event time, so a broken time must not change its output.
    source = get_source("okta:system")
    sample = copy.deepcopy(source.samples[0])
    expected = source.normalize(sample)
    sample["published"] = "not a time"
    with pytest.raises(TimeError):
        parse_time(sample["published"])
    assert source.normalize(sample) == expected
