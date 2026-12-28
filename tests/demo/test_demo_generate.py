"""The raw log generator: same input, same bytes, and every object parses cleanly."""

import hashlib
import os
import random

import pytest

from trailgrep import demo
from trailgrep.demo import logs as generator
from trailgrep.demo import objects
from trailgrep.ingest import IndexRule, ObjectStats, process_object
from trailgrep.objstore import LocalStore

NOW = 1797775200.0          # 2026-12-20T14:00:00Z, a Sunday


def _hashes(root):
    out = {}
    for folder, _, names in os.walk(root):
        for name in names:
            path = os.path.join(folder, name)
            with open(path, "rb") as handle:
                out[os.path.relpath(path, root)] = hashlib.sha256(handle.read()).hexdigest()
    return out


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    root = str(tmp_path_factory.mktemp("demo-logs"))
    return root, demo.generate(root, days=2, events=6000, now=NOW, seed=7)


def test_same_seed_and_now_give_the_same_bytes(made, tmp_path):
    root, first = made
    second = demo.generate(str(tmp_path), days=2, events=6000, now=NOW, seed=7)
    assert first["files"] == second["files"]
    assert _hashes(root) == _hashes(str(tmp_path))
    assert len(first["files"]) > 50


def test_another_seed_gives_other_bytes(made, tmp_path):
    root, _ = made
    demo.generate(str(tmp_path), days=2, events=6000, now=NOW, seed=8)
    assert _hashes(root) != _hashes(str(tmp_path))


def test_the_demo_data_is_the_same_on_every_python_version():
    """From Python 3.12 `sum` corrects the rounding of each step when it adds floats,
    so a total of weights made with it can differ in its last digit from the one an
    older version makes, and with it the number of events an hour gets and every
    value drawn after that. The web fixtures are made from this data and compared
    byte for byte. The numbers below are those of Python 3.9."""
    assert objects.added_up([0.1] * 10) == 0.9999999999999999     # 1.0 with `sum` from 3.12
    assert objects.added_up([]) == 0.0
    world, period, _ = generator.plan(1798113600.0, generator.DAYS, 1)    # 24 Dec 2026, noon
    made = {}
    for module in generator.MODULES:
        rng = random.Random("1/%s" % module.SOURCE)
        made[module.SOURCE] = len(module.background(world, rng, period, 200))
    assert made == {
        "aws:cloudtrail": 198, "aws:vpcflow": 200, "okta:system": 188, "github:audit": 199,
        "google:workspace": 199, "k8s:audit": 198, "zeek:dns": 199, "slack:audit": 199,
        "1password:events": 199, "osquery:results": 199}


def test_every_source_is_present_and_the_total_is_close(made):
    _, result = made
    assert set(result["sources"]) == set(demo.SOURCES)
    assert all(count > 0 for count in result["sources"].values())
    assert 5000 <= result["events"] <= 7000
    assert len(result["stories"]) == 5


def test_every_object_parses_with_its_real_source_type(made):
    root, result = made
    store = LocalStore(root)
    infos = {info.key: info for info in store.list("")}
    seen = dict.fromkeys(demo.SOURCES, 0)
    for entry in result["files"]:
        source = entry["source"]
        rule = IndexRule(id="r", name="r", index="demo", source_type=source,
                         prefix=result["prefixes"][source],
                         **generator.reader_options(source))
        stats = ObjectStats()
        events = list(process_object(store, infos[entry["key"]], rule, stats=stats))
        # Only the lines written on purpose are refused, and they are not events.
        assert stats.bad_records == entry.get("malformed", 0), (entry["key"], stats.error)
        assert stats.time_fallbacks == 0, entry["key"]
        assert stats.step_errors == 0, (entry["key"], stats.error)
        assert len(events) == entry["events"], entry["key"]
        for event in events:
            assert event["_type"] == source
            assert result["start"][:19] <= event["_time"][:19] < result["end"][:19], (
                entry["key"], event["_time"])
        seen[source] += len(events)
    assert seen == result["sources"]


def test_one_source_has_a_few_lines_its_reader_cannot_use(made):
    import gzip
    import json
    root, result = made
    assert set(result["malformed"]) == {"osquery:results"}
    marked = [entry for entry in result["files"] if entry.get("malformed")]
    assert sum(entry["malformed"] for entry in marked) == result["malformed"]["osquery:results"]
    assert 2 <= result["malformed"]["osquery:results"] <= 12
    assert all(entry["source"] == "osquery:results" for entry in marked)
    kinds = set()
    for entry in marked:
        with gzip.open(os.path.join(root, *entry["key"].split("/")), "rt",
                       encoding="utf-8") as handle:
            for line in handle.read().splitlines():
                try:
                    value = json.loads(line)
                except ValueError:
                    kinds.add("cut off")
                    continue
                if not isinstance(value, dict):
                    kinds.add("not an object")
    assert kinds == {"cut off", "not an object"}


def test_keys_match_each_source_types_own_layout(made):
    from trailgrep.ingest import compile_rule
    _, result = made
    for entry in result["files"]:
        source = entry["source"]
        rule = compile_rule(IndexRule(id="r", name="r", index="demo", source_type=source,
                                      prefix=result["prefixes"][source],
                                      **generator.reader_options(source)))
        assert rule.matches(entry["key"]), entry["key"]


def test_only_documentation_and_private_addresses(made):
    import gzip
    import ipaddress
    import re
    root, result = made
    allowed = [ipaddress.ip_network(net) for net in (
        "198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24", "10.0.0.0/8", "172.16.0.0/12",
        "192.168.0.0/16")]
    # A dotted quad after `/` is a version in a user agent, such as Chrome/131.0.0.0.
    pattern = re.compile(rb"(?<![\d./])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")
    for entry in result["files"]:
        with gzip.open(os.path.join(root, *entry["key"].split("/")), "rb") as handle:
            data = handle.read()
        for found in set(pattern.findall(data)):
            try:
                address = ipaddress.ip_address(found.decode("ascii"))
            except ValueError:
                continue    # not an address: a part is above 255
            assert any(address in net for net in allowed), (entry["key"], found)


def test_demo_utc_fields_preserve_precision_and_folder_boundaries():
    moment = NOW + 3 * 60 + 1.125
    assert objects.iso(moment) == "2026-12-20T14:03:01Z"
    assert objects.iso_millis(moment) == "2026-12-20T14:03:01.125Z"
    assert objects.iso_micros(moment) == "2026-12-20T14:03:01.125000Z"
    assert objects.iso_nanos(moment) == "2026-12-20T14:03:01.125000000Z"
    assert objects.folders(moment) == "2026/12/20"
    assert objects.folders(moment, hour=True) == "2026/12/20/14"
    assert objects.folders(moment, minute=True) == "2026/12/20/14/03"
    assert objects.folders(951782400, minute=True) == "2000/02/29/00/00"
