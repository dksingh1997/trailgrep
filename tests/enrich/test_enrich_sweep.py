"""Every step type, run over events built to break it: a step never raises on what an
event holds, and every compile error names its step."""

import copy
import random

import pytest

from enrich_mmdb_writer import build
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.ingest.transforms import (STEP_TYPES, TransformError, apply_steps, compile_steps,
                                      preview_steps)

pytest.importorskip("trailgrep.query.parser")
pytest.importorskip("trailgrep.query.expr")

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}

HMAC_KEY = "0123456789abcdef0123456789abcdef"


def every_step(tmp_path):
    """One or more configurations of every step type, all reading the field `v`."""
    store = LookupTableStore(tmp_path / "tables")
    store.put("assets", b"network,owner\n198.51.100.0/24,alice\nexample.com,bob\n",
              key_type="cidr")
    store.put("geo", build({"198.51.100.0/24": {"country": {"iso_code": "NL"}}}))
    store.put("intel", b"indicator,type,source,confidence,tags\n198.51.100.7,ip,S,90,x\n"
                       b"evil.example.com,domain,S,50,y\n", key_type="cidr")
    csv_path = tmp_path / "legacy.csv"
    csv_path.write_bytes(b"key,value\na,1\n")
    specs = [
        {"type": "add_field", "field": "added", "value": {"a": [1]}},
        {"type": "add_metadata"},
        {"type": "extract_timestamp", "fields": ["v", "v.time"]},
        {"type": "extract_timestamp", "fields": ["v"], "format": "%Y-%m-%d %H:%M:%S"},
        {"type": "extract_timestamp", "fields": ["v"], "regex": r"(\d{4}-\d\d-\d\dT[\d:]+Z)"},
        {"type": "parse_json_fields", "fields": ["v", "v.inner"]},
        {"type": "parse_json_fields", "fields": "*"},
        {"type": "unroll_array", "field": "v"},
        {"type": "unroll_array", "field": "v", "target": "item", "index_field": "position"},
        {"type": "rename", "fields": {"v": "w.x", "v.a": "moved"}},
        {"type": "drop_fields", "fields": ["v.a", "v.b.c", "nope"]},
        {"type": "normalize"},
        {"type": "lookup_enrich", "path": str(csv_path), "field": "v", "target": "legacy"},
        {"type": "set", "field": "out", "expression": 'concat(v, "-", v.a, tostring(len(v)))'},
        {"type": "set", "fields": {"a": "v + 1", "b": "upper(v)", "c": "split(v, \",\")",
                                   "d": "json_extract(v, \"a\")", "e": "replace(v, v, v)"}},
        {"type": "filter", "expression": 'v != "never" or isnull(v)'},
        {"type": "drop", "expression": 'v == "never-equal-to-this"'},
        {"type": "add_field", "field": "gated", "value": 1, "when": "len(v) > 3 and v.a > 0"},
        {"type": "redact", "fields": ["v", "v.a"]},
        {"type": "redact", "fields": ["v"], "mode": "hmac", "key": HMAC_KEY},
        {"type": "redact", "fields": ["v.a.b"], "mode": "remove"},
        {"type": "redact", "patterns": ["email", "ipv4", "credit_card", "us_ssn", "aws_access_key",
                                        "jwt", "bearer_token", "password"]},
        {"type": "redact", "fields": ["v"], "pattern": r"(\w+)@", "mask": "", "keep_last": 2},
        {"type": "hash", "fields": ["v", "v.a"]},
        {"type": "hash", "fields": ["v", "other"], "target": "fingerprint", "algorithm": "md5"},
        {"type": "parse_kv", "field": "v"},
        {"type": "parse_kv", "field": "v", "target": "kv", "pair_separator": ";",
         "value_separator": ":", "overwrite": True, "remove_source": True},
        {"type": "parse_regex", "field": "v", "pattern": r"(?P<first>\S+)\s*(?P<rest>.*)"},
        {"type": "parse_grok", "field": "v", "pattern": "%{IPORHOST:host} %{GREEDYDATA:rest}"},
        {"type": "parse_grok", "field": "v", "patterns": ["%{COMBINEDAPACHELOG}",
                                                          "%{SYSLOGLINE}"]},
        {"type": "parse_csv", "field": "v", "columns": ["a", "b", "c"]},
        {"type": "parse_syslog", "field": "v", "target": "syslog"},
        {"type": "parse_cef", "field": "v", "target": "cef"},
        {"type": "parse_leef", "field": "v", "target": "leef"},
        {"type": "parse_url", "field": "v", "target": "url"},
        {"type": "parse_xml", "field": "v", "target": "xml"},
        {"type": "convert", "fields": {"v": "int"}},
        {"type": "convert", "fields": {"v": "float", "v.a": "bool"}, "on_error": "remove"},
        {"type": "convert", "fields": {"v": "timestamp"}},
        {"type": "convert", "fields": {"v": "string", "v.a": "number"}},
        {"type": "lowercase", "fields": ["v", "v.a"]},
        {"type": "uppercase", "fields": ["v", "v.a"]},
        {"type": "coalesce", "fields": ["nope", "v.a", "v"], "target": "first", "default": "d"},
        {"type": "flatten"},
        {"type": "flatten", "field": "v", "separator": "__", "depth": 2},
        {"type": "truncate", "fields": ["v", "v.a"], "max_chars": 5, "suffix": ".."},
        {"type": "truncate", "fields": "*", "max_chars": 3},
        {"type": "sample", "rate": 1.0, "key": "v"},
        {"type": "sample", "rate": 0.5, "key": "v.a", "keep_when": "len(v) > 2", "seed": 1},
        {"type": "dedupe", "fields": ["v", "v.a"], "window_seconds": 60, "time_field": "v.time"},
        {"type": "lookup", "table": "assets", "field": "v", "target": "asset"},
        {"type": "lookup", "table": "geo", "field": "v", "target": "db"},
        {"type": "lookup", "table": "assets", "field": "v", "output": {"owner": "who"}},
        {"type": "geoip", "table": "geo", "field": "v", "target": "where", "cache_size": 2},
        {"type": "geoip", "table": "geo", "fields": {"v.a": "w1", "v": "w2"},
         "skip_private": False},
        {"type": "threat_intel", "tables": ["intel", "assets"], "fields": ["v", "v.a"],
         "all_matches": True, "match_subdomains": True},
        {"type": "script", "source": 'out = concat(v, "!")\nif len(v) > 3 { rename v to w }\n'
                                     'del v.a\nn = v + 1\ndrop if v == "never-equal"'},
        {"type": "python", "function": lambda event: event},
    ]
    return specs, store


TEXTS = [
    "", " ", "plain words", "a=1 b=2 c=\"three four\"", "198.51.100.7", "::ffff:198.51.100.7",
    "evil.example.com", "http://evil.example.com:8080/a/b.php?x=1&y=2#frag", "2026-12-20T10:00:00Z",
    "2026-12-20 10:00:00", '{"a": {"b": 1}, "inner": "[1, 2]"}', "[1, 2, 3]", "{broken json",
    "<a b='c'><d>e</d></a>", "<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>", "<a><b></a>",
    "<34>1 2026-12-20T10:00:00Z host app 1 ID - msg", "<13>Dec 20 10:00:00 host app[1]: msg",
    "CEF:0|V|P|1|7|N|3|src=198.51.100.7 msg=a b c", "CEF:0|V|P", "LEEF:2.0|V|P|1|e|^|a=1^b=2",
    '198.51.100.7 - - [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"',
    "alice@example.com 4111 1111 1111 1111 078-05-1120 AKIAIOSFODNN7EXAMPLE password=hunter2",
    "a,b,\"c,d\",e", "\"unclosed, quote", "true", "0", "-1.5e300", "1e999", "NaN", "0x1F",
    "\x00\x01\x02", "\ud800", "é" * 50, "日本語", "x" * 5000, "=" * 100, "%{IP}" * 50, "(" * 200,
    "\\" * 99, "a\nb\r\nc\td", "%s%n%x", "${jndi:ldap://example.com/a}", "'; drop table x; --",
    " leading and trailing ", "A" * 64, "d41d8cd98f00b204e9800998ecf8427e", "CVE-2099-10001",
]
VALUES = [None, True, False, 0, -1, 2 ** 70, 1.5, float("inf"), float("-inf"), float("nan"),
          [], {}, [None], [[]], [{}], {"a": None}, {"a": {"b": {"c": "deep"}}},
          {"a": [1, "two", None, {"b": 3}]}, {"time": "2026-12-20T10:00:00Z", "a": 1},
          {"": ""}, {"a.b": 1}, {"_x": 1}, [1, "198.51.100.7", {"a": "evil.example.com"}],
          {"a": "x" * 3000, "b": {"c": ["y"] * 50}}]


def odd_events():
    events = [{}]
    for value in TEXTS + VALUES:
        events.append({"v": value})
        events.append({"v": value, "other": "x", "_time": "2026-12-20T10:00:00.000Z"})
    rng = random.Random(7)
    for _ in range(150):
        depth = rng.randint(0, 4)
        value = rng.choice(TEXTS + VALUES)
        for _ in range(depth):
            value = rng.choice([[value], {"a": value}, {"b": {"c": value}}, [value, value],
                                {"a": value, "time": rng.choice(TEXTS)}])
        events.append({"v": copy.deepcopy(value), rng.choice(["a", "w", "out", "url"]): value})
    return events


def test_every_step_type_is_in_the_sweep(tmp_path):
    specs, _ = every_step(tmp_path)
    assert {spec["type"] for spec in specs} == set(STEP_TYPES)


def test_no_step_raises_on_events_built_to_break_it(tmp_path):
    specs, store = every_step(tmp_path)
    events = odd_events()
    assert len(events) > 250
    for spec in specs:
        compiled = compile_steps([spec], allow_python=True, tables=store)
        for event in events:
            sample = copy.deepcopy(event)
            try:
                result = apply_steps(compiled, sample, METADATA)
            except Exception as err:  # noqa: BLE001 - the point of the test
                raise AssertionError("step %r raised %s: %s on %r"
                                     % (spec, type(err).__name__, err, event))
            assert result is None or type(result) is dict or (
                type(result) is list and all(type(item) is dict for item in result)), spec


def test_all_steps_chained_do_not_raise_either(tmp_path):
    specs, store = every_step(tmp_path)
    rng = random.Random(11)
    events = odd_events()
    for _ in range(40):
        chain = [spec for spec in rng.sample(specs, 12) if spec["type"] != "python"]
        compiled = compile_steps(chain, tables=store)
        for event in rng.sample(events, 40):
            apply_steps(compiled, copy.deepcopy(event), METADATA)
        # And preview gives a report for the same chain, with no errors in it.
        report = preview_steps(chain, rng.sample(events, 5), tables=store)
        for entry in report:
            for step in entry["steps"]:
                assert not [change for change in step["changes"] if "error" in change], step


def test_compile_errors_always_name_the_step_number_and_type():
    bad = [
        {"type": "set"}, {"type": "filter"}, {"type": "drop"}, {"type": "redact"},
        {"type": "hash"}, {"type": "parse_kv"}, {"type": "parse_regex", "field": "a"},
        {"type": "parse_grok", "field": "a"}, {"type": "parse_csv", "field": "a"},
        {"type": "parse_syslog"}, {"type": "parse_cef"}, {"type": "parse_leef"},
        {"type": "parse_url", "field": "a"}, {"type": "parse_xml"}, {"type": "convert"},
        {"type": "lowercase"}, {"type": "uppercase"}, {"type": "coalesce"},
        {"type": "flatten", "depth": 0}, {"type": "truncate"}, {"type": "sample"},
        {"type": "dedupe"}, {"type": "lookup"}, {"type": "geoip"}, {"type": "threat_intel"},
        {"type": "script"}, {"type": "python"}, {"type": "add_field"},
        {"type": "extract_timestamp"}, {"type": "parse_json_fields"}, {"type": "unroll_array"},
        {"type": "rename"}, {"type": "drop_fields"}, {"type": "lookup_enrich"},
    ]
    covered = {spec["type"] for spec in bad}
    assert covered == set(STEP_TYPES) - {"add_metadata", "normalize"}
    good = {"type": "add_field", "field": "ok", "value": 1}
    for spec in bad:
        with pytest.raises(TransformError) as caught:
            compile_steps([good, spec], allow_python=True)
        assert str(caught.value).startswith("step 2 (%s): " % (spec["type"],)), str(caught.value)
    # The `when` option is checked the same way on any step.
    with pytest.raises(TransformError, match=r"step 1 \(add_field\): 'when': "):
        compile_steps([dict(good, when="status >=")])
    for steps in (None, "text", {"type": "set"}, 5):
        with pytest.raises(TransformError, match="steps must be a list"):
            compile_steps(steps)
    for spec, message in (("set", "step 1 must be an object"), ({"type": "nope"}, "unknown type"),
                          ({}, "unknown type None"), ({"type": ["set"]}, "unknown type")):
        with pytest.raises(TransformError, match=message):
            compile_steps([spec])


def test_every_step_type_refuses_an_option_it_does_not_know(tmp_path):
    specs, store = every_step(tmp_path)
    seen = set()
    for spec in specs:
        wrong = dict(spec, no_such_option=1)
        with pytest.raises(TransformError) as caught:
            compile_steps([wrong], allow_python=True, tables=store)
        message = str(caught.value)
        assert message.startswith("step 1 (%s): unknown option 'no_such_option'"
                                  % (spec["type"],)), message
        # The message lists what the step does take, or says that it takes nothing.
        assert "this step takes" in message, message
        seen.add(spec["type"])
    assert seen == set(STEP_TYPES)
    with pytest.raises(TransformError, match=r"step 1 \(normalize\): unknown option 'style' "
                                             r"\(this step takes no options\)"):
        compile_steps([{"type": "normalize", "style": "ecs"}])
    # `when` is an option of every step, so it is never reported as unknown.
    for spec in specs:
        if "when" not in spec:
            compile_steps([dict(spec, when="not isnull(v)")], allow_python=True, tables=store)


def test_a_misspelled_option_is_reported_not_ignored():
    for spec, name in (({"type": "add_field", "field": "a", "valeu": 1}, "valeu"),
                       ({"type": "rename", "feilds": {"a": "b"}}, "feilds"),
                       ({"type": "unroll_array", "field": "a", "index": "i"}, "index"),
                       ({"type": "extract_timestamp", "fields": ["t"], "tz": "UTC"}, "tz"),
                       ({"type": "lookup_enrich", "path": "x.csv", "field": "a", "key": "k"},
                        "key")):
        with pytest.raises(TransformError, match="unknown option %r" % (name,)):
            compile_steps([spec])
