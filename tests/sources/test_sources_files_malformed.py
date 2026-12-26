"""Line parsers and normalisers on damaged input, for every source that has a parser.

A parser must never raise. It returns None when a line holds no event (blank, header,
comment) and otherwise a non-empty object, at least `{"message": line}`.
"""

import copy
import json
import os
import random
import re

import pytest

from trailgrep.core import flatten
from trailgrep.sources import list_sources, source_records
from trailgrep.sources._common import ALLOWED_FIELDS, ENTITY_FIELDS, NETWORK_FIELDS, SPEC_FIELDS

SOURCES = list_sources()
WITH_PARSER = [source for source in SOURCES
               if source.parse_line is not None or source.line_parser is not None]
WITH_HOOKS = [source for source in SOURCES
              if source in WITH_PARSER or source.unwrap]
SPEC = os.path.join(os.path.dirname(__file__), "..", "..", "docs", "spec", "event-model.md")

NASTY = [
    "", " ", "\t", "\n", "\r\n", "-", "- - -", "#", "# comment", "#fields", "#Fields:",
    "#separator", "#separator \\x", "#types\ttime", "{}", "{", "}", "[]", "[1, 2]", "null",
    "true", "0", "-1", "1e999", '"just a string"', '{"a": 1}', '{"a": [1, {"b": null}]}',
    '{"message": "nested"}', '{"a": 1} trailing', "{" * 200, "[" * 5000, '"' * 9, "'" * 9,
    "\\", "\\x", "\\x1", "a\\x00b", "\x00", "\x00\x01\x02\x1d\x1e\x7f", "\ufeff", "\ufffd" * 5,
    "\u202e\u200b", "é" * 50, "日本語のログ行", "x" * 100000, " ".join(["-"] * 500),
    "\t".join(["x"] * 500), ",".join(["1"] * 500), "<", "<>", "<34>", "<999>1 ", "<34>1",
    "<34>1 - - - - - [", '<34>1 - - - - - [a b="', "<34>Dec", "Dec 99 99:99:99 h a: b",
    "Feb 30 00:00:00 h a: b", "type=", "type=X msg=audit(", "type=X msg=audit(1:1):",
    "type=X msg=audit(1.1:1): a=' b=\" c=", "REPORT", "START RequestId:", "END",
    "0000-00-00\t00:00:00", "9999-99-99\t99:99:99\t" + "\t".join(["-"] * 40),
    "[20/Dec/2026:11:12:30 +0000]", '1.2.3.4 - - [] "" 0 0', '" " " " " "',
    "2 111122223333", "1797763800123456,", "1797763800123456" + "," * 20, "20261220 10:50:10,",
    "99999999999999999999999999999,a,b,c,d,e,f,g,h,i", "::1", "999.999.999.999",
]


def parser_of(source):
    return source.line_parser() if source.line_parser is not None else source.parse_line


def check(source, parse, line):
    result = parse(line)
    assert result is None or (type(result) is dict and result), (source.id, line[:80], result)
    if result is not None:
        json.dumps(result)  # plain JSON values only
        ecs = source.normalize(result)
        assert isinstance(ecs, dict)
        assert set(flatten(ecs)) <= ALLOWED_FIELDS
    return result


def sample_lines(source):
    return [sample["message"] for sample in source.samples
            if isinstance(sample.get("message"), str)]


def test_the_sources_with_a_line_parser_are_the_expected_ones():
    assert sorted(source.id for source in WITH_PARSER) == [
        "apache:access", "aws:alb", "aws:cloudfront", "aws:cloudwatch", "aws:ecs",
        "aws:eksaudit", "aws:lambda", "aws:rdsaudit", "aws:s3access", "aws:tgwflow",
        "aws:vpcflow", "fastly:http", "linux:auditd", "nginx:access", "syslog:rfc3164",
        "syslog:rfc5424", "zeek:conn", "zeek:dns", "zeek:http", "zeek:notice", "zeek:ssl"]


@pytest.mark.parametrize("source", WITH_PARSER, ids=[source.id for source in WITH_PARSER])
def test_parsers_survive_nasty_lines(source):
    stateful = parser_of(source)
    for line in NASTY:
        check(source, source.parse_line, line)
        check(source, stateful, line)  # the same parser object sees every line in turn
    for value in (None, 5, 1.5, True, b"bytes", ["list"], {"a": 1}):
        assert source.parse_line(value) in (None, {"message": value})
        assert parser_of(source)(value) in (None, {"message": value})
    # A header-following parser still reads a good line after all that.
    for line in sample_lines(source)[:1]:
        assert check(source, parser_of(source), line)


@pytest.mark.parametrize("source", WITH_PARSER, ids=[source.id for source in WITH_PARSER])
def test_parsers_survive_truncated_sample_lines(source):
    for line in sample_lines(source):
        step = max(1, len(line) // 150)
        for end in range(0, len(line), step):
            check(source, source.parse_line, line[:end])
            check(source, source.parse_line, line[end:])


@pytest.mark.parametrize("source", WITH_PARSER, ids=[source.id for source in WITH_PARSER])
def test_parsers_survive_mutated_sample_lines(source):
    rng = random.Random(20261220)
    junk = ['"', "'", "[", "]", "{", "}", "\\", "\t", " ", ",", "=", ":", "-", "\x00", "\x1d",
            "é", "%", "#", "<", ">", "9" * 30, ""]
    for line in sample_lines(source):
        for _ in range(150):
            chars = list(line)
            for _ in range(rng.randint(1, 4)):
                chars[rng.randrange(len(chars))] = rng.choice(junk)
            check(source, source.parse_line, "".join(chars))
        parts = re.split(r"([ \t,])", line)
        for _ in range(60):
            shuffled = parts[:]
            rng.shuffle(shuffled)
            check(source, source.parse_line, "".join(shuffled))


@pytest.mark.parametrize("source", WITH_HOOKS, ids=[source.id for source in WITH_HOOKS])
def test_source_records_never_raises_on_odd_records(source):
    odd = [{}, {"message": None}, {"message": 5}, {"message": ["a"]}, {"message": {"a": 1}},
           {"message": ""}, {"message": "\x00"}, {"other": "field"}, {"message": "x", "k": 1}]
    for key in source.unwrap:
        odd += [{key: None}, {key: "text"}, {key: []}, {key: [None, 1, "x", [], {}]},
                {key: [{"message": "x"}, {"message": None}, {"a": {"b": 1}}], "shared": 1},
                {key: {"not": "a list"}}]
    out = list(source_records(source, copy.deepcopy(odd)))
    assert all(type(record) is dict for record in out)
    for record in out:
        assert isinstance(source.normalize(record), dict)


@pytest.mark.parametrize("source", WITH_HOOKS, ids=[source.id for source in WITH_HOOKS])
def test_samples_normalise_the_same_before_and_after_the_hooks(source):
    # Ingest gets the right `ecs` whether or not it has started to call source_records.
    for sample in source.samples:
        records = list(source_records(source, [copy.deepcopy(sample)]))
        assert len(records) == 1, "a sample is one event"
        assert source.normalize(records[0]) == source.normalize(sample)
        json.dumps(records[0])
        # A second pass changes nothing: the hooks can be applied twice by mistake.
        again = list(source_records(source, [copy.deepcopy(records[0])]))
        assert [source.normalize(record) for record in again] == [source.normalize(sample)]


def test_the_spec_table_lists_exactly_the_fields_the_sources_may_set():
    with open(SPEC, encoding="utf-8") as handle:
        text = handle.read()
    section = text.split("## 4. Normalised fields", 1)[1].split("\n## ", 1)[0]
    listed = set()
    for row in section.splitlines():
        if row.startswith("| `ecs."):
            listed.update(re.findall(r"`ecs\.([a-z_.]+)`", row.split("|")[1]))
    # The fields for entity pages are written by the sources already; the table may
    # list them or not yet, and nothing else may differ.
    assert listed - ENTITY_FIELDS == SPEC_FIELDS | NETWORK_FIELDS
    assert listed <= ALLOWED_FIELDS
    assert NETWORK_FIELDS <= listed and len(NETWORK_FIELDS) == 11


def test_every_source_sets_only_fields_of_the_spec_table():
    used = set()
    for source in SOURCES:
        if source.normalize is None:
            continue
        for sample in source.samples:
            used.update(flatten(source.normalize(sample)))
    assert used <= ALLOWED_FIELDS
    # Every network field is in use by at least one source.
    assert NETWORK_FIELDS <= used
