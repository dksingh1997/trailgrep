"""What the Elasticsearch bulk door and the OTLP door make of JSON nested too deep.

Both refused it only because the JSON decoder raised RecursionError, which Python 3.9
does near 950 levels and Python 3.12.16 does not at 3,000. The limit is a number now
(`TRAILGREP_JSON_MAX_DEPTH`, 128), the same on every Python.

`deep_decoder` makes this Python behave like the one that reads further: with the
recursion limit raised, the decoder of 3.9 reads 3,000 levels too. Every test that
takes it runs both ways and must give the same answer.
"""

import json
import sys

import pytest

from trailgrep.core import jsondepth
from trailgrep.intake import elastic, otlp

LIMIT = jsondepth.MAX_DEPTH
SHAPES = ["arrays", "objects", "mixed"]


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
    """A document that nests `depth` levels: an object, and the rest inside it."""
    return '{"deep": %s}' % nested(shape, depth - 1, inner)


def measured(value):
    """How deep a decoded value nests, counted level by level."""
    depth = 0
    level = [value] if isinstance(value, (dict, list)) else []
    while level:
        depth += 1
        level = [child for node in level
                 for child in (node.values() if isinstance(node, dict) else node)
                 if isinstance(child, (dict, list))]
    return depth


# -- Elasticsearch bulk -------------------------------------------------------------------


def bulk(*documents):
    lines = []
    for document in documents:
        lines.append('{"index": {}}')
        lines.append(document)
    return elastic.parse_bulk(("\n".join(lines) + "\n").encode("utf-8"))


@pytest.mark.parametrize("shape", SHAPES)
def test_a_bulk_document_at_the_limit_is_stored(shape, deep_decoder):
    fits = record(LIMIT, shape)
    found = bulk('{"n": 1}', fits, '{"n": 2}')
    assert found.events == [{"n": 1}, json.loads(fits), {"n": 2}]
    assert found.errors == 0


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("depth", [LIMIT + 1, 600, 3000])
def test_a_bulk_document_past_the_limit_fails_alone(shape, depth, deep_decoder):
    found = bulk('{"n": 1}', record(depth, shape), '{"n": 2}')
    assert found.events == [{"n": 1}, {"n": 2}]
    assert found.errors == 1
    statuses = [item["index"]["status"] for item in found.items]
    assert statuses == [201, 400, 201]
    assert found.items[1]["index"]["error"] == {
        "type": "mapper_parsing_exception",
        "reason": "The document is not valid JSON, so it was not stored."}


@pytest.mark.parametrize("damaged", ["[" * 3000, record(3000, inner="1 2"),
                                     record(300, inner="1 2"), '{"a":' * 3000],
                         ids=["open", "two-values", "shallower", "open-objects"])
def test_a_damaged_bulk_document_fails_alone_however_deep_the_damage_lies(damaged,
                                                                         deep_decoder):
    found = bulk('{"n": 1}', damaged, '{"n": 2}')
    assert found.events == [{"n": 1}, {"n": 2}] and found.errors == 1
    assert found.items[1]["index"]["error"]["type"] == "mapper_parsing_exception"


@pytest.mark.parametrize("depth", [LIMIT + 1, 3000])
def test_a_bulk_action_line_nested_too_deep_is_malformed(depth, deep_decoder):
    action = '{"index": {"_index": %s}}' % nested("arrays", depth)
    with pytest.raises(elastic.BulkError) as refused:
        elastic.parse_bulk(('{"index": {}}\n{"n": 1}\n%s\n{"n": 2}\n' % action).encode("utf-8"))
    assert "Malformed action/metadata line [3]: it is not valid JSON" in refused.value.reason
    assert refused.value.status == 400


def test_a_bulk_body_a_hundred_thousand_levels_deep_is_refused_as_before():
    found = bulk('{"n": 1}', record(100000))
    assert found.events == [{"n": 1}] and found.errors == 1
    with pytest.raises(elastic.BulkError):
        elastic.parse_bulk(nested("objects", 100000).encode("utf-8") + b"\n{}\n")


def test_a_wide_bulk_document_is_stored(deep_decoder):
    wide = {"rows": [[number, {"n": number}] for number in range(3000)], "text": "[{" * 3000,
            "log": nested("arrays", 5000)}
    assert bulk(json.dumps(wide)).events == [wide]


# -- OTLP as JSON -----------------------------------------------------------------------


def any_value(levels, kind="array"):
    """An OTLP AnyValue that nests `levels` arrays or key-value lists."""
    value = {"stringValue": "leaf"}
    for _ in range(levels):
        if kind == "array":
            value = {"arrayValue": {"values": [value]}}
        else:
            value = {"kvlistValue": {"values": [{"key": "k", "value": value}]}}
    return value


def export(*records):
    body = {"resourceLogs": [{"scopeLogs": [{"logRecords": list(records)}]}]}
    return json.dumps(body).encode("utf-8")


FINE = {"body": {"stringValue": "fine"}}


@pytest.mark.parametrize("kind, levels", [("array", otlp.MAX_DEPTH + 5), ("array", 160),
                                          ("kvlist", otlp.MAX_DEPTH + 5), ("kvlist", 120)])
def test_an_otlp_value_nested_too_deeply_rejects_its_record_only(kind, levels, deep_decoder):
    # A value of OTLP takes three or four levels of JSON for one of its own, so the
    # JSON of a request may nest far deeper than an event may.
    body = export({"body": any_value(levels, kind)}, FINE)
    assert measured(json.loads(body)) <= otlp.JSON_BODY_DEPTH
    assert levels < 100 or measured(json.loads(body)) > 3 * LIMIT
    batch = otlp.decode_json(body)
    assert batch.events == [{"body": "fine"}]
    assert (batch.received, batch.rejected) == (2, 1)
    assert "nested more than %d levels deep" % (otlp.MAX_DEPTH,) in batch.message()


def test_an_otlp_value_at_its_own_limit_is_stored(deep_decoder):
    batch = otlp.decode_json(export({"body": any_value(otlp.MAX_DEPTH - 1)}, FINE))
    assert batch.rejected == 0 and len(batch.events) == 2
    assert measured(batch.events[0]["body"]) == otlp.MAX_DEPTH - 1


def test_an_otlp_request_is_read_up_to_its_own_depth_and_refused_past_it(deep_decoder):
    # 8 levels of the request around the value, and three for each array in it.
    levels = (otlp.JSON_BODY_DEPTH - 8) // 3
    body = export({"body": any_value(levels)}, FINE)
    assert measured(json.loads(body)) == otlp.JSON_BODY_DEPTH
    batch = otlp.decode_json(body)
    assert batch.events == [{"body": "fine"}] and batch.rejected == 1
    for more in (1, 1000):
        # Written as text: the encoder of this Python does not go 3,000 levels deep.
        value = ('{"arrayValue": {"values": [' * (levels + more) + '{"stringValue": "leaf"}'
                 + "]}}" * (levels + more))
        body = ('{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"body": %s}, %s]}]}]}'
                % (value, json.dumps(FINE))).encode("utf-8")
        with pytest.raises(otlp.OtlpError) as refused:
            otlp.decode_json(body)
        assert "nested too deeply" in str(refused.value)


@pytest.mark.parametrize("body", [
    b"[" * 3000, b'{"resourceLogs": ' + b"[" * 3000,
    nested("mixed", 3000, inner="1 2").encode("utf-8"),
    nested("objects", 3000).encode("utf-8"),
], ids=["open", "open-in-the-request", "two-values", "objects"])
def test_an_otlp_body_three_thousand_levels_deep_is_nested_too_deeply(body, deep_decoder):
    with pytest.raises(otlp.OtlpError) as refused:
        otlp.decode_json(body)
    assert "nested too deeply" in str(refused.value)


def test_an_otlp_body_a_hundred_thousand_levels_deep_is_refused_as_before():
    for body in (b"[" * 100000, nested("objects", 100000).encode("utf-8")):
        with pytest.raises(otlp.OtlpError) as refused:
            otlp.decode_json(body)
        assert "nested too deeply" in str(refused.value)


def test_a_damaged_otlp_body_that_is_not_deep_still_says_what_is_wrong(deep_decoder):
    with pytest.raises(otlp.OtlpError) as refused:
        otlp.decode_json(b'{"resourceLogs": [' + b"[" * 300 + b" nope")
    assert "does not parse" in str(refused.value)
