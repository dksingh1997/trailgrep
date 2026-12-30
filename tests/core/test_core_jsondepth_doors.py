"""Every other door that decodes JSON from outside refuses the same depth on every Python.

The API, the MCP endpoint, lookup tables, threat feeds, the parsers of the source
types, the stream readers and the HTTP transport of the vendor pulls each caught the
RecursionError of the JSON decoder and answered "nested too deep" or "not JSON" for
it. Python 3.9 raises it near 950 levels and Python 3.12.16 not at 3,000, so the same
body was refused on one and accepted on the other. The limit is a number now
(`TRAILGREP_JSON_MAX_DEPTH`, 128) and these doors ask `trailgrep.core.jsondepth`.

`deep_decoder` makes this Python behave like the one that reads further: with the
recursion limit raised, the decoder of 3.9 reads 3,000 levels too. Every test that
takes it runs both ways and must give the same answer.
"""

import io
import json
import sys

import pytest

from trailgrep.api import ApiError, Request
from trailgrep.aws.sqs import NotificationError, parse_s3_notification
from trailgrep.collect.transport import Response
from trailgrep.core import jsondepth
from trailgrep.enrich import indicators, tables
from trailgrep.enrich.stix import TaxiiClient, TaxiiError, parse_stix
from trailgrep.lookups import formats as lookup_formats
from trailgrep.lookups.errors import LookupsError
from trailgrep.mcp import jsonrpc
from trailgrep.sources._common import json_object
from trailgrep.streams.decode import decode_payload

LIMIT = jsondepth.MAX_DEPTH
SHAPES = ["arrays", "objects", "mixed"]
# One level past the limit, past what every decoder reads, and what Python 3.12.16 read.
TOO_DEEP = [LIMIT + 1, 600, 3000]


@pytest.fixture(params=[None, 20000], ids=["decoder-as-it-is", "decoder-that-reads-deep"])
def deep_decoder(request):
    before = sys.getrecursionlimit()
    if request.param:
        sys.setrecursionlimit(request.param)
    try:
        yield request.param
    finally:
        sys.setrecursionlimit(before)


def nested(shape, depth, inner="1"):
    """JSON text that nests `depth` levels: arrays, objects, or the two in turn."""
    opening, closing = [], []
    for level in range(depth):
        if shape == "objects" or (shape == "mixed" and level % 2 == 0):
            opening.append('{"a":')
            closing.append("}")
        else:
            opening.append("[")
            closing.append("]")
    return "".join(opening) + inner + "".join(reversed(closing))


def record(depth, shape="arrays", inner="1"):
    """An object that nests `depth` levels."""
    return '{"deep": %s}' % nested(shape, depth - 1, inner)


DAMAGED_DEEP = ["[" * 3000, '{"a":' * 3000, record(3000, "mixed", inner="1 2"),
                "[" * 3000 + "]" * 1500]
DAMAGED_IDS = ["open-arrays", "open-objects", "two-values", "half-closed"]


# -- the API ----------------------------------------------------------------------------


def api_body(text):
    request = Request.build("POST", "/v1/things", body=text.encode("utf-8"),
                            headers={"content-type": "application/json"})
    return request.json()


@pytest.mark.parametrize("shape", SHAPES)
def test_an_api_body_at_the_limit_is_read_and_past_it_is_a_bad_request(shape, deep_decoder):
    fits = nested(shape, LIMIT)
    assert api_body(fits) == json.loads(fits)
    for depth in TOO_DEEP:
        with pytest.raises(ApiError) as refused:
            api_body(nested(shape, depth))
        assert refused.value.status == 400
        assert "nested too deep" in refused.value.message


@pytest.mark.parametrize("text", DAMAGED_DEEP, ids=DAMAGED_IDS)
def test_a_damaged_api_body_deeper_than_the_limit_gets_one_answer(text, deep_decoder):
    # "Nested too deep" from a decoder that never reaches the damage, and so from every one.
    with pytest.raises(ApiError) as refused:
        api_body(text)
    assert refused.value.status == 400 and "nested too deep" in refused.value.message


def test_a_damaged_api_body_that_is_not_deep_still_says_where(deep_decoder):
    for text in ('{"a": [1, 2,, 3]}', "[" * LIMIT, "[" + "[1]," * 500 + "x]"):
        with pytest.raises(ApiError) as refused:
            api_body(text)
        assert refused.value.status == 400 and "does not parse" in refused.value.message


def test_a_wide_api_body_is_read(deep_decoder):
    wide = {"rows": [[number, {"n": number}] for number in range(3000)], "text": "[{" * 3000,
            "log": nested("arrays", 5000)}
    assert api_body(json.dumps(wide)) == wide


# -- MCP --------------------------------------------------------------------------------


@pytest.mark.parametrize("shape", SHAPES)
def test_an_mcp_message_at_the_limit_is_read_and_past_it_is_a_parse_error(shape,
                                                                          deep_decoder):
    fits = nested(shape, LIMIT)
    assert jsonrpc.parse(fits) == json.loads(fits)
    assert jsonrpc.parse(fits.encode("utf-8")) == json.loads(fits)
    for text in [nested(shape, depth) for depth in TOO_DEEP] + DAMAGED_DEEP:
        for message in (text, text.encode("utf-8")):
            with pytest.raises(jsonrpc.JsonRpcError) as refused:
                jsonrpc.parse(message)
            assert refused.value.code == jsonrpc.PARSE_ERROR
            assert "nested too deep" in refused.value.message


# -- lookup tables ----------------------------------------------------------------------


@pytest.mark.parametrize("shape", SHAPES)
def test_a_lookup_table_as_a_json_array_is_refused_past_the_limit(shape, deep_decoder):
    row = '{"ip": "198.51.100.7", "owner": %s}'
    fits = "[%s]" % (row % nested(shape, LIMIT - 2))
    assert b"198.51.100.7" in lookup_formats.array_to_lines(fits.encode("utf-8"))
    for depth in TOO_DEEP:
        over = "[%s]" % (row % nested(shape, depth))
        with pytest.raises(LookupsError) as refused:
            lookup_formats.array_to_lines(over.encode("utf-8"))
        assert 400 <= refused.value.status < 500
        assert "nested too deep" in refused.value.message


@pytest.mark.parametrize("depth", TOO_DEEP)
def test_a_lookup_table_as_json_lines_is_refused_past_the_limit(depth, deep_decoder):
    data = ('{"ip": "198.51.100.7"}\n' + record(depth, "mixed") + "\n").encode("utf-8")
    with pytest.raises(tables.LookupTableError) as refused:
        tables.read_jsonl(io.BytesIO(data), "owners")
    assert "line 2 is not valid JSON" in str(refused.value)
    columns, rows = tables.read_jsonl(io.BytesIO(b'{"ip": "198.51.100.7", "o": {"n": 1}}\n'),
                                      "owners")
    assert sorted(columns) == ["ip", "o.n"] and len(rows) == 1


# -- threat feeds -----------------------------------------------------------------------


@pytest.mark.parametrize("depth", TOO_DEEP)
def test_a_feed_nested_too_deep_gives_no_indicators_and_raises_nothing(depth, deep_decoder):
    for text in (nested("arrays", depth), record(depth, "mixed"),
                 '[{"ip_address": "198.51.100.7", "x": %s}]' % nested("mixed", depth),
                 '{"vulnerabilities": [{"cveID": "CVE-2024-0001", "x": %s}]}'
                 % nested("arrays", depth),
                 '{"Event": {"Attribute": [{"type": "ip-dst", "value": "198.51.100.7", '
                 '"to_ids": true, "x": %s}]}}' % nested("objects", depth),
                 '{"type": "bundle", "objects": [%s]}' % nested("mixed", depth)):
        for data in (text, text.encode("utf-8")):
            assert list(indicators.parse_feodo(data)) == []
            assert list(indicators.parse_cisa_kev(data)) == []
            assert list(indicators.parse_misp_event(data)) == []
            assert indicators.misp_manifest_events(data) == []
            assert list(parse_stix(data)) == []


def test_a_feed_of_ordinary_depth_is_still_read(deep_decoder):
    feodo = '[{"ip_address": "198.51.100.7", "port": 443, "status": "online"}]'
    assert [found["indicator"] for found in indicators.parse_feodo(feodo)] == ["198.51.100.7"]
    kev = '{"vulnerabilities": [{"cveID": "CVE-2024-0001"}]}'
    assert [found["indicator"] for found in indicators.parse_cisa_kev(kev)] == ["CVE-2024-0001"]
    manifest = '{"5f1b0e2c-0000-4000-8000-000000000001": {"timestamp": "1700000000"}}'
    assert indicators.misp_manifest_events(manifest) \
        == ["5f1b0e2c-0000-4000-8000-000000000001"]


@pytest.mark.parametrize("depth", TOO_DEEP)
def test_a_taxii_answer_nested_too_deep_is_invalid_json(depth, deep_decoder):
    root = "https://taxii.example.org/api1/"
    for body in (record(depth, "mixed"), nested("arrays", depth)):
        client = TaxiiClient(root, lambda url, headers, body=body: (200, {}, body.encode()))
        with pytest.raises(TaxiiError) as refused:
            client.discovery(root)
        assert "invalid JSON" in str(refused.value)
    fine = TaxiiClient(root, lambda url, headers: (200, {}, b'{"title": "t"}'))
    assert fine.discovery(root) == {"title": "t"}


# -- the parsers of the source types ------------------------------------------------------


@pytest.mark.parametrize("shape", SHAPES)
def test_json_inside_a_log_line_is_an_object_no_deeper_than_the_limit(shape, deep_decoder):
    fits = record(LIMIT, shape)
    assert json_object(fits) == json.loads(fits)
    assert json_object("  " + fits + "\n") == json.loads(fits)
    for text in [record(depth, shape) for depth in TOO_DEEP] + DAMAGED_DEEP \
            + ['{"a":' * 3000 + "}", record(3000, shape, inner="1 2")]:
        assert json_object(text) is None
    assert json_object(json.dumps({"text": "[" * 5000})) == {"text": "[" * 5000}


# -- Kafka and Kinesis records ------------------------------------------------------------


@pytest.mark.parametrize("shape", SHAPES)
def test_a_stream_record_past_the_limit_is_kept_as_text(shape, deep_decoder):
    fits = record(LIMIT, shape)
    assert decode_payload(fits.encode("utf-8")) == [json.loads(fits)]
    # A list is one level around the events it holds.
    assert decode_payload(("[%s, %s]" % (fits, '{"n": 1}')).encode("utf-8")) \
        == [json.loads(fits), {"n": 1}]
    for depth in TOO_DEEP:
        over = record(depth, shape)
        assert decode_payload(over.encode("utf-8")) == [{"message": over}]
        both = "[%s, %s]" % (over, '{"n": 1}')
        assert decode_payload(both.encode("utf-8")) == [{"message": both}]
        lines = '{"n": 1}\n%s\n{"n": 2}\n' % over
        assert decode_payload(lines.encode("utf-8")) \
            == [{"n": 1}, {"message": over}, {"n": 2}]


@pytest.mark.parametrize("text", DAMAGED_DEEP, ids=DAMAGED_IDS)
def test_a_damaged_stream_record_is_kept_as_text_however_deep(text, deep_decoder):
    assert decode_payload(text.encode("utf-8")) == [{"message": text}]


def test_a_cloudwatch_log_line_past_the_limit_is_kept_as_text(deep_decoder):
    def payload(*messages):
        return json.dumps({"messageType": "DATA_MESSAGE", "logGroup": "g", "logStream": "s",
                           "owner": "111122223333",
                           "logEvents": [{"id": str(number), "timestamp": 1700000000000,
                                          "message": message}
                                         for number, message in enumerate(messages)]})

    fits, over = record(LIMIT - 4, "mixed"), record(3000, "mixed")
    events = decode_payload(payload(fits, over, record(LIMIT + 1)).encode("utf-8"))
    assert events[0]["deep"] == json.loads(fits)["deep"]
    assert events[1]["message"] == over and "deep" not in events[1]
    assert events[2]["message"] == record(LIMIT + 1)
    assert [event["cloudwatch"]["id"] for event in events] == ["0", "1", "2"]


# -- the HTTP transport of the vendor pulls, and the queue of S3 notifications ------------


@pytest.mark.parametrize("shape", SHAPES)
def test_a_vendor_answer_past_the_limit_is_not_json_to_its_caller(shape, deep_decoder):
    fits = record(LIMIT, shape)
    assert Response(200, {}, fits.encode("utf-8")).json() == json.loads(fits)
    for text in [record(depth, shape) for depth in TOO_DEEP] + DAMAGED_DEEP:
        with pytest.raises(ValueError) as refused:
            Response(200, {}, text.encode("utf-8")).json()
        assert not isinstance(refused.value, RecursionError)
        assert "nested too deep" in str(refused.value)
    with pytest.raises(json.JSONDecodeError):
        Response(200, {}, b'{"a": ').json()


@pytest.mark.parametrize("text", [record(3000), nested("arrays", 3000), "[" * 3000],
                         ids=["object", "array", "open"])
def test_a_queue_message_nested_too_deep_is_no_notification(text, deep_decoder):
    for body in (text, text.encode("utf-8")):
        with pytest.raises(NotificationError):
            parse_s3_notification(body)


# -- a hundred thousand levels, as before -------------------------------------------------


def test_a_depth_of_a_hundred_thousand_gets_the_answers_it_always_got():
    deep, array = record(100000), nested("arrays", 100000)
    with pytest.raises(ApiError) as bad_request:
        api_body(array)
    assert bad_request.value.status == 400 and "nested too deep" in bad_request.value.message
    with pytest.raises(jsonrpc.JsonRpcError) as parse_error:
        jsonrpc.parse(deep)
    assert "nested too deep" in parse_error.value.message
    with pytest.raises(LookupsError) as not_a_table:
        lookup_formats.array_to_lines(array.encode("utf-8"))
    assert "nested too deep" in not_a_table.value.message
    with pytest.raises(tables.LookupTableError):
        tables.read_jsonl(io.BytesIO(deep.encode("utf-8") + b"\n"), "owners")
    assert list(indicators.parse_feodo(array)) == [] and list(parse_stix(deep)) == []
    assert list(indicators.parse_cisa_kev(deep)) == []
    assert json_object(deep) is None
    assert decode_payload(deep.encode("utf-8")) == [{"message": deep}]
    with pytest.raises(ValueError):
        Response(200, {}, deep.encode("utf-8")).json()
    with pytest.raises(NotificationError):
        parse_s3_notification(deep)
