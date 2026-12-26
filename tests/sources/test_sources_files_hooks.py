"""The registry hooks: `parse_line`, `line_parser`, `unwrap` and `source_records`."""

import copy
import re

import pytest

from trailgrep.sources import SourceType, get_source, list_sources, source_records
from trailgrep.sources import _cloudwatch
from trailgrep.sources._common import (HeaderedLines, clf_time, host_port, json_object, line_of,
                                    make_time, named_fields, request_parts, split_fields,
                                    url_parts)

VPC_HEADER = ("version account-id interface-id srcaddr dstaddr srcport dstport protocol "
              "packets bytes start end action log-status")
VPC_LINE = ("2 111122223333 eni-0a1b2c3d4e5f60718 198.51.100.24 10.0.1.25 40112 22 6 12 "
            "1840 1797764400 1797764460 REJECT OK")


def lines(*texts):
    return [{"message": text} for text in texts]


def run(source_id, records):
    return list(source_records(get_source(source_id), records))


def fake(**fields):
    base = dict(id="test:hooks", title="t", category="network", connection=("s3",),
                default_format="text", setup="1. a\n2. b\n")
    base.update(fields)
    return SourceType(**base)


# -- the registry fields -------------------------------------------------------------


def test_hooks_are_optional_and_default_to_nothing():
    source = fake()
    assert source.parse_line is None
    assert source.line_parser is None
    assert source.unwrap == ()
    records = [{"message": "a"}, {"b": 1}]
    assert list(source_records(source, records)) == records
    assert list(source_records(None, records)) == records


def test_existing_sources_keep_their_fields_and_defaults():
    trail = get_source("aws:cloudtrail")
    assert trail.default_format == "cloudtrail"
    assert trail.timestamp_paths == ("eventTime",)
    assert trail.unwrap == ("Records",)
    flow = get_source("aws:vpcflow")
    assert flow.default_format == "text" and flow.default_compression == "gzip"
    assert flow.timestamp_paths == ("start", "end")
    assert get_source("azure:activity").unwrap == ("records",)
    # Sources that needed no hook did not get one.
    for source_id in ("okta:system", "github:audit", "custom:json", "k8s:audit"):
        source = get_source(source_id)
        assert source.parse_line is None and source.line_parser is None
        assert source.unwrap == ()


# -- parse_line and line_parser --------------------------------------------------------


def test_parsed_fields_replace_the_line():
    source = fake(parse_line=lambda line: {"word": line.upper()})
    assert list(source_records(source, lines("a", "b"))) == [{"word": "A"}, {"word": "B"}]


def test_none_drops_a_bare_line_and_keeps_a_richer_record():
    source = fake(parse_line=lambda line: None if line.startswith("#") else {"v": line})
    records = lines("#header", "x") + [{"message": "#comment", "logGroup": "g"}]
    assert list(source_records(source, records)) == [
        {"v": "x"}, {"message": "#comment", "logGroup": "g"}]


def test_an_empty_or_non_dict_result_counts_as_no_event():
    for result in ({}, [], "text", 0):
        source = fake(parse_line=lambda line, result=result: result)
        assert list(source_records(source, lines("a"))) == []


def test_other_fields_of_the_record_survive_and_parsed_fields_win():
    source = fake(parse_line=lambda line: {"level": "warn", "owner": "parsed"})
    record = {"message": "x", "owner": "111122223333", "logGroup": "/app"}
    assert list(source_records(source, [record])) == [
        {"owner": "parsed", "logGroup": "/app", "level": "warn"}]


def test_a_parser_that_raises_falls_back_to_the_line():
    def explode(line):
        raise RuntimeError("boom")

    source = fake(parse_line=explode)
    assert list(source_records(source, lines("a"))) == [{"message": "a"}]


def test_records_without_a_string_message_pass_through():
    source = fake(parse_line=lambda line: {"parsed": True})
    records = [{"a": 1}, {"message": {"already": "an object"}}, {"message": 5}]
    assert list(source_records(source, copy.deepcopy(records))) == records


def test_line_parser_is_made_once_per_call_and_wins_over_parse_line():
    made = []

    def factory():
        seen = []
        made.append(seen)

        def parse(line):
            seen.append(line)
            return {"n": len(seen)}
        return parse

    source = fake(parse_line=lambda line: {"stateless": True}, line_parser=factory)
    assert list(source_records(source, lines("a", "b"))) == [{"n": 1}, {"n": 2}]
    assert list(source_records(source, lines("c"))) == [{"n": 1}]  # a new object, new state
    assert made == [["a", "b"], ["c"]]


def test_source_records_is_lazy():
    def endless():
        while True:
            yield {"message": "x"}

    stream = source_records(fake(parse_line=lambda line: {"v": line}), endless())
    assert next(stream) == {"v": "x"}


# -- unwrap ----------------------------------------------------------------------------


def test_unwrap_yields_the_elements_and_copies_the_wrapper_fields():
    source = fake(unwrap=("items",))
    wrapper = {"owner": "o", "kind": "batch", "items": [{"a": 1}, {"a": 2, "kind": "own"}]}
    assert list(source_records(source, [wrapper])) == [
        {"a": 1, "owner": "o", "kind": "batch"}, {"a": 2, "kind": "own", "owner": "o"}]


def test_unwrap_leaves_other_records_alone_and_drops_non_objects():
    source = fake(unwrap=("items", "Records"))
    records = [{"a": 1}, {"items": "not a list"}, {"items": [1, "x", None, {"b": 2}]},
               {"Records": [{"c": 3}]}, {"items": []}]
    assert list(source_records(source, records)) == [
        {"a": 1}, {"items": "not a list"}, {"b": 2}, {"c": 3}]


def test_unwrap_then_parse():
    source = fake(unwrap=("logEvents",), parse_line=lambda line: {"text": line})
    wrapper = {"logGroup": "g", "logEvents": [{"id": "1", "message": "hello"}]}
    assert list(source_records(source, [wrapper])) == [
        {"id": "1", "logGroup": "g", "text": "hello"}]


def test_cloudtrail_and_azure_wrappers_are_unrolled():
    events = [{"eventName": "ConsoleLogin"}, {"eventName": "GetObject"}]
    assert run("aws:cloudtrail", [{"Records": copy.deepcopy(events)}]) == events
    # The streaming `cloudtrail` format yields single events; they pass through.
    assert run("aws:cloudtrail", copy.deepcopy(events)) == events
    records = [{"operationName": "A"}, {"operationName": "B"}]
    assert run("azure:activity", [{"records": copy.deepcopy(records)}]) == records
    assert run("azure:signin", [{"records": copy.deepcopy(records)}]) == records


def test_cloudwatch_envelope_is_unrolled_with_its_log_group():
    document = _cloudwatch.envelope(
        "111122223333", "/aws/lambda/process-orders", "2026/12/20/[$LATEST]0a1b",
        [{"id": "1", "timestamp": 1797763200100, "message": '{"level":"INFO","msg":"ok"}'},
         {"id": "2", "timestamp": 1797763200200, "message": "plain text"}])
    control = {"messageType": "CONTROL_MESSAGE", "owner": "CloudwatchLogs", "logGroup": "",
               "logStream": "", "subscriptionFilters": [], "logEvents": []}
    out = run("aws:cloudwatch", [control, document])
    assert len(out) == 2  # the control message holds no events
    assert out[0]["message"] == {"level": "INFO", "msg": "ok"}
    assert out[1]["message"] == "plain text"
    for event in out:
        assert event["logGroup"] == "/aws/lambda/process-orders"
        assert event["owner"] == "111122223333"
        assert event["messageType"] == "DATA_MESSAGE"
        assert "logEvents" not in event
    assert [event["timestamp"] for event in out] == [1797763200100, 1797763200200]


# -- aws:vpcflow, the source the hook was added for --------------------------------


def test_vpcflow_lines_become_fields_through_the_hook():
    out = run("aws:vpcflow", lines(VPC_HEADER, VPC_LINE, "", "   "))
    assert len(out) == 1
    event = out[0]
    assert "message" not in event
    assert event["srcaddr"] == "198.51.100.24" and event["dstport"] == 22
    assert event["start"] == 1797764400 and event["action"] == "REJECT"
    ecs = get_source("aws:vpcflow").normalize(event)
    assert ecs == get_source("aws:vpcflow").normalize({"message": VPC_LINE})
    assert ecs["event"]["outcome"] == "failure"


def test_vpcflow_follows_a_custom_format_header():
    header = "srcaddr dstaddr action start pkt-srcaddr"
    out = run("aws:vpcflow", lines(header, "10.0.0.5 10.0.0.9 ACCEPT 1797764400 10.0.0.7"))
    assert out == [{"srcaddr": "10.0.0.5", "dstaddr": "10.0.0.9", "action": "ACCEPT",
                    "start": 1797764400, "pkt-srcaddr": "10.0.0.7"}]
    # The next object starts again with the default fields.
    assert run("aws:vpcflow", lines(VPC_LINE))[0]["interface-id"] == "eni-0a1b2c3d4e5f60718"


def test_vpcflow_stateless_hook_and_malformed_lines():
    source = get_source("aws:vpcflow")
    assert source.parse_line(VPC_HEADER) is None
    assert source.parse_line("") is None
    assert source.parse_line(VPC_LINE)["bytes"] == 1840
    for bad in ("garbage line", "2 111122223333", VPC_LINE + " extra", "\x00\xff", "- " * 14):
        assert source.parse_line(bad) == {"message": bad}
        assert run("aws:vpcflow", lines(bad)) == [{"message": bad}]


# -- cloudflare key patterns -------------------------------------------------------


def test_cloudflare_datasets_are_told_apart_by_their_folder():
    http = re.compile(get_source("cloudflare:http").key_regex)
    dns = re.compile(get_source("cloudflare:dns").key_regex)
    name = "20261220/20261220T102000Z_20261220T102100Z_a1b2c3d4.log.gz"
    for folder in ("http/", "logs/http_requests/", "cf/HTTP-Requests/", "zone-a/gateway_http/"):
        assert http.search(folder + name) and not dns.search(folder + name), folder
    for folder in ("dns/", "logs/dns_logs/", "cf/Gateway-DNS/", "x/dns_firewall_logs/"):
        assert dns.search(folder + name) and not http.search(folder + name), folder
    # A folder whose name only contains the word is not taken for the dataset.
    assert http.search("dnsmasq-team/" + name) and dns.search("httpd/" + name)


def test_cloudflare_unlabelled_paths_match_both_and_need_a_prefix():
    # Logpush names every dataset's files alike, so without a folder that names the
    # dataset nothing in the key says which one it is. The setup notes tell the user to
    # give each job its own path and to set it as the source prefix.
    name = "20261220/20261220T102000Z_20261220T102100Z_a1b2c3d4.log.gz"
    for source_id in ("cloudflare:http", "cloudflare:dns"):
        source = get_source(source_id)
        assert re.search(source.key_regex, name)
        assert re.search(source.key_regex, "logpush/" + name)
        assert not re.search(source.key_regex, "http/20261220/ownership-challenge-a1b2.txt")
        assert "own path" in source.setup or "prefix" in source.setup


# -- shared helpers -------------------------------------------------------------------


def test_headered_lines():
    parser = HeaderedLines(("a", "b", "c"), numeric=("b",))
    assert parser("x 5 -") == {"a": "x", "b": 5}
    assert parser("only two") == {"message": "only two"}
    assert parser("some plain words") == {"a": "some", "b": "plain", "c": "words"}
    assert parser("c a") is None  # a header: lower-case names, one of them known
    assert parser("1 2") == {"c": "1", "a": "2"}
    assert parser("") is None and parser(None) is None and parser(7) is None
    assert parser("- -") == {"message": "- -"}


def test_split_fields_keeps_quotes_and_brackets_whole():
    line = '198.51.100.24 - alice [20/Dec/2026:10:00:00 +0000] "GET /a b HTTP/1.1" 200 "-"'
    assert split_fields(line) == ["198.51.100.24", "-", "alice", "20/Dec/2026:10:00:00 +0000",
                                  "GET /a b HTTP/1.1", "200", "-"]
    assert split_fields('"say \\"hi\\"" x') == ['say \\"hi\\"', "x"]
    # An unescaped quote inside a field is text, unless a space follows it: then the
    # field ends there. That is the one case a client can use to shift the fields.
    assert split_fields('"say "hi"there" x') == ['say "hi"there', "x"]
    assert split_fields('"a "b" c" x') == ['a "b', 'c"', "x"]
    assert split_fields("") == [] and split_fields(None) == [] and split_fields(5) == []
    assert split_fields('"unterminated x') == ['"unterminated', "x"]


@pytest.mark.parametrize("value, expected", [
    ("[10/Oct/2000:13:55:36 -0700]", "2000-10-10T20:55:36Z"),
    ("20/Dec/2026:10:00:00 +0000", "2026-12-20T10:00:00Z"),
    ("20/Dec/2026:10:00:00", "2026-12-20T10:00:00Z"),
    ("06/Feb/2019:00:00:38 +0530", "2019-02-05T18:30:38Z"),
    ("31/Feb/2026:10:00:00 +0000", None),
    ("20/Xyz/2026:10:00:00 +0000", None),
    ("not a time", None), ("", None), (None, None), (5, None),
])
def test_clf_time(value, expected):
    assert clf_time(value) == expected


def test_small_parsers():
    assert host_port("192.0.2.10:443") == ("192.0.2.10", 443)
    assert host_port("[2001:db8::1]:8080") == ("2001:db8::1", 8080)
    assert host_port("-") == (None, None) and host_port(None) == (None, None)
    assert request_parts("GET /a?b=1 HTTP/1.1") == ("GET", "/a?b=1", "HTTP/1.1")
    assert request_parts("garbage") == (None, None, None)
    assert url_parts("https://www.example.com:443/a/b?x=1") == ("www.example.com", "/a/b")
    assert url_parts("/only/path?q=1") == (None, "/only/path")
    assert url_parts(None) == (None, None)
    assert json_object('{"a": 1}') == {"a": 1}
    for bad in ("[1]", "{broken", "text", "", None, 5, '{"a": 1} trailing'):
        assert json_object(bad) is None
    assert line_of({"message": "m"}) == "m" and line_of({"line": "l"}) == "l"
    assert line_of({"message": 5}) is None and line_of("text") is None
    assert make_time(2026, 12, 20, 10, 0, 0) == "2026-12-20T10:00:00Z"
    assert make_time(2026, 12, 20, 10, 0, 0, 250000, 60) == "2026-12-20T09:00:00.250000Z"
    assert make_time(2026, 2, 30) is None and make_time("x", 1, 1) is None
    assert named_fields(("a", "b", "c"), ("1", "-", "x"), ("a",)) == {"a": 1, "c": "x"}


def test_every_line_source_declares_a_stateless_parser_too():
    # A caller without per-object state (a push receiver) uses parse_line.
    for source in list_sources():
        if source.line_parser is not None:
            assert source.parse_line is not None, source.id
