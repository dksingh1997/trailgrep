"""Checks that hold for every SaaS and identity source added with the second batch of
collectors: definition, samples, timestamps, known fields and safety on odd input.

These repeat the registry-wide checks for exactly the sources listed here, so they hold
whether or not the registry test's own list has been updated.
"""

import copy
import ipaddress
import json
import re

import pytest

from trailgrep.core import flatten, parse_time
from trailgrep.sources import CATEGORIES, CONNECTIONS, get_source
from trailgrep.sources._common import ALLOWED_FIELDS, ENTITY_FIELDS, NETWORK_FIELDS, SPEC_FIELDS

SAAS2_IDS = [
    "entra:audit", "entra:signin", "gitlab:audit", "google:alerts", "jamf:audit",
    "jamf:inventory", "lacework:alerts", "lacework:audit", "m365:audit", "openai:audit",
    "snowflake:access", "snowflake:login", "snowflake:query", "sophos:alerts",
    "sophos:events", "sublime:audit", "sublime:messages", "tailscale:audit",
    "tailscale:network",
]
OUTCOMES = ("success", "failure", "unknown")
DOC_NETWORKS = [ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
JUNK = [None, "", "x", 0, -7, 1.5, float("nan"), float("inf"), True, [], ["a", None], {},
        {"k": "v"}, [{"k": 1}], "9" * 300]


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


@pytest.fixture(params=SAAS2_IDS)
def source(request):
    found = get_source(request.param)
    assert found is not None, "source %s is not registered" % request.param
    return found


def test_definition_is_complete(source):
    assert re.match(r"^[a-z0-9]+:[a-z0-9]+$", source.id)
    assert source.title
    assert source.category in CATEGORIES and source.category != "custom"
    assert source.connection and all(kind in CONNECTIONS for kind in source.connection)
    assert source.default_format == "jsonl" and source.default_compression == "auto"
    assert isinstance(source.timestamp_paths, tuple) and source.timestamp_paths
    assert re.search(r"(?m)^1\. ", source.setup) and re.search(r"(?m)^2\. ", source.setup)
    assert len(source.samples) >= 2
    for sample in source.samples:
        assert isinstance(sample, dict) and sample
        json.dumps(sample)  # samples must be plain JSON


def test_module_names_its_documentation(source):
    import sys
    doc = sys.modules[source.normalize.__wrapped__.__module__].__doc__
    assert "Documentation:" in doc and "https://" in doc


def test_samples_use_only_fake_addresses_and_domains(source):
    dumped = json.dumps(source.samples)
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
    for domain in re.findall(r"@([A-Za-z0-9.-]+\.[a-z]{2,})", dumped):
        assert domain.endswith(("example.com", "example.org", "example.net")), domain


def test_every_sample_timestamp_resolves(source):
    for sample in source.samples:
        flat = flatten(sample)
        values = [flat[path][0] for path in source.timestamp_paths if path in flat]
        assert values, "no timestamp path of %s found in sample" % source.id
        when = parse_time(values[0])
        assert when.year == 2026 and when.month == 12 and when.day == 20


def test_samples_normalise_to_known_fields(source):
    results = []
    for sample in source.samples:
        before = copy.deepcopy(sample)
        ecs = source.normalize(sample)
        assert sample == before, "normalize must not change its input"
        assert isinstance(ecs, dict) and ecs
        json.dumps(ecs)
        flat = flatten(ecs)
        assert set(flat) <= ALLOWED_FIELDS, set(flat) - ALLOWED_FIELDS
        assert "event.provider" in flat and "event.action" in flat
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
    assert len(set(results)) == len(results)  # the samples show different cases


def test_samples_include_a_failure_or_unusual_case(source):
    outcomes = {flatten(source.normalize(sample)).get("event.outcome", [None])[0]
                for sample in source.samples}
    assert outcomes & {"failure", "unknown"}, outcomes


@pytest.mark.parametrize("value", [None, "", "text", 5, 1.5, True, [], [1, 2], ["a"], b"bytes"])
def test_normalize_returns_empty_for_non_objects(source, value):
    assert source.normalize(value) == {}


def test_normalize_accepts_empty_and_unrelated_objects(source):
    raw = source.normalize.__wrapped__
    for event in ({}, {"unrelated": 1}, {"a": {"b": [1, {"c": None}]}}, {"": ""}, {1: 2}):
        assert isinstance(raw(event), dict)
        assert isinstance(source.normalize(event), dict)


def test_normalize_never_raises_on_malformed_samples(source):
    """Swap every value of every sample for junk, and drop every key, one at a time."""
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
