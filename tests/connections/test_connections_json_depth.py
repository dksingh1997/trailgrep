"""What the push receivers make of JSON nested too deep is the same on every Python.

They used to refuse such an event only because the JSON decoder raised RecursionError.
Python 3.9 raises it near 950 levels; Python 3.12.16 reads 3,000 levels without it,
so there the Splunk HEC door stored an event that 3.9 refused, and the JSON door took
an item that 3.9 called "not valid JSON". The limit is a number now
(`TRAILGREP_JSON_MAX_DEPTH`, 128) and the receivers check it themselves.

`deep_decoder` makes this Python behave like the one that reads further: with the
recursion limit raised, the decoder of 3.9 reads 3,000 levels too. Every test that
takes it runs both ways and must give the same answer.
"""

import json
import sys

import pytest

from trailgrep.connections.receivers import (PushRejected, json_line, parse_hec_events,
                                             parse_json_events)
from trailgrep.connections.senders import MAX_EVENTS
from trailgrep.core import jsondepth

LIMIT = jsondepth.MAX_DEPTH
REACH = jsondepth.MOST_MAX_DEPTH      # as deep as every decoder reads
SHAPES = ["arrays", "objects", "mixed"]
NOT_JSON = "not valid JSON"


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
    """An event that nests `depth` levels: an object, and the rest inside it."""
    return '{"deep": %s}' % nested(shape, depth - 1, inner)


def push(text, told=None):
    return parse_json_events(text.encode("utf-8"), told)


# -- the tests that failed on Python 3.12.16, with a decoder that reads deep --------------

TOO_DEEP = '{"a": ' + "[" * 3000 + "]" * 3000 + "}"


def test_a_hec_event_nested_too_deep_is_refused_as_invalid_data(deep_decoder):
    with pytest.raises(PushRejected) as refused:
        parse_hec_events(('{"event": {"n": 1}}{"event": %s}' % TOO_DEEP).encode("utf-8"))
    assert (refused.value.status, refused.value.code) == (400, "invalid_request")
    assert refused.value.hec == {"text": "Invalid data format", "code": 6,
                                 "invalid-event-number": 1}


def test_a_json_item_nested_too_deep_is_one_refused_item_among_the_others(deep_decoder):
    told = []
    body = ('{"n": 1}\n' + TOO_DEEP + '\n{"n": 2}\n').encode("utf-8")
    records, errors, received = parse_json_events(body, told)
    assert records == [{"n": 1}, {"n": 2}] and received == 3
    assert errors == [{"item": 2, "error": NOT_JSON}]
    assert [(item, code, text[:10]) for item, code, text in told] \
        == [(2, "invalid_json", '{"a": [[[[')]
    # Alone in the body it is refused too, and nothing is raised.
    assert parse_json_events(TOO_DEEP.encode("utf-8")) \
        == ([], [{"item": 1, "error": NOT_JSON}], 1)


# -- the JSON door ----------------------------------------------------------------------


@pytest.mark.parametrize("shape", SHAPES)
def test_a_json_event_at_the_limit_is_taken_in_every_kind_of_body(shape, deep_decoder):
    fits = record(LIMIT, shape)
    event = json.loads(fits)
    assert push(fits) == ([event], [], 1)
    assert push(json.dumps(event, indent=1)) == ([event], [], 1)
    assert push('{"n": 1}\n%s\n{"n": 2}\n' % fits) == ([{"n": 1}, event, {"n": 2}], [], 3)
    assert push('[{"n": 1}, %s, {"n": 2}]' % fits) == ([{"n": 1}, event, {"n": 2}], [], 3)
    assert push('[\n{"n": 1},\n%s\n]' % fits) == ([{"n": 1}, event], [], 2)


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("depth", [LIMIT + 1, 300, REACH])
def test_a_json_event_past_the_limit_is_one_refused_item(shape, depth, deep_decoder):
    over = record(depth, shape)
    refused = [{"item": 2, "error": NOT_JSON}]
    assert push(over) == ([], [{"item": 1, "error": NOT_JSON}], 1)
    assert push('{"n": 1}\n%s\n{"n": 2}\n' % over) == ([{"n": 1}, {"n": 2}], refused, 3)
    # As the second element of an array body: every decoder reads the body, so the
    # events beside it are taken.
    told = []
    assert push('[{"n": 1}, %s, {"n": 2}]' % over, told) == ([{"n": 1}, {"n": 2}], refused, 3)
    assert [(item, code) for item, code, _ in told] == [(2, "invalid_json")]
    assert json.loads(told[0][2]) == json.loads(over)
    assert push('[\n{"n": 1},\n%s,\n{"n": 2}\n]' % over) == ([{"n": 1}, {"n": 2}], refused, 3)


@pytest.mark.parametrize("depth", [REACH + 1, 3000])
def test_a_body_deeper_than_every_decoder_reads_is_read_line_by_line(depth, deep_decoder):
    # A decoder that gives up on the body reads it line by line, and so does one that
    # does not: on one line, the whole body is the item that is refused.
    over = record(depth, "mixed")
    one_refused = ([], [{"item": 1, "error": NOT_JSON}], 1)
    assert push(over) == one_refused
    assert push('[{"n": 1}, %s, {"n": 2}]' % over) == one_refused
    assert push('[{"n": 1}, %s, {"n": 2}]' % nested("arrays", depth)) == one_refused
    assert push('{"n": 1}\n%s\n{"n": 2}\n' % over) \
        == ([{"n": 1}, {"n": 2}], [{"item": 2, "error": NOT_JSON}], 3)
    told = []
    records, errors, received = push('[\n{"n": 1},\n%s,\n{"n": 2}\n]' % over, told)
    # Five lines, and the one that is an object by itself is the only event.
    assert (records, received) == ([{"n": 2}], 5)
    assert [error["item"] for error in errors] == [1, 2, 3, 5]
    assert [code for _, code, _ in told] == ["invalid_json"] * 4


def test_a_depth_of_a_hundred_thousand_is_refused_as_before():
    over = record(100000)
    assert push(over) == ([], [{"item": 1, "error": NOT_JSON}], 1)
    assert push('{"n": 1}\n%s\n{"n": 2}\n' % over) \
        == ([{"n": 1}, {"n": 2}], [{"item": 2, "error": NOT_JSON}], 3)
    with pytest.raises(PushRejected) as refused:
        parse_hec_events(('{"event": {"n": 1}}{"event": %s}' % over).encode("utf-8"))
    assert refused.value.hec["invalid-event-number"] == 1
    assert json_line(over) is None


def test_an_item_that_is_no_object_is_still_called_that(deep_decoder):
    # A list is refused for being a list, however deep, while every decoder reads it.
    body = '[{"n": 1}, %s, 7, {"n": 2}]' % nested("arrays", 300)
    assert push(body) == ([{"n": 1}, {"n": 2}],
                          [{"item": 2, "error": "not a JSON object"},
                           {"item": 3, "error": "not a JSON object"}], 4)


def test_wide_events_and_brackets_inside_strings_are_taken(deep_decoder):
    events = [
        {"rows": [[number, {"n": number, "tags": ["a", "b"]}] for number in range(3000)]},
        {"text": "[" * 5000, "more": "{" * 5000 + "]" * 300},
        {"said": 'he said "[[[" and \\ then {{{ ' * 400, "[{": ['"[', '\\"{', "\\", "]" * 900]},
        {"log": nested("arrays", 5000), "again": json.dumps({"log": nested("mixed", 5000)})},
        {"wide": [[n] for n in range(2000)], "deep": json.loads(nested("mixed", LIMIT - 1))},
    ]
    assert push(json.dumps(events)) == (events, [], len(events))
    assert push("\n".join(json.dumps(event, ensure_ascii=False) for event in events)) \
        == (events, [], len(events))
    for event in events:
        assert push(json.dumps(event)) == ([event], [], 1)


def test_a_deep_event_after_a_wide_one_is_refused(deep_decoder):
    wide = json.dumps([[number, {"n": number}] for number in range(2000)])
    over = '{"wide": %s, "deep": %s}' % (wide, nested("mixed", LIMIT))
    fits = '{"wide": %s, "deep": %s}' % (wide, nested("mixed", LIMIT - 1))
    assert push("[%s, %s]" % (over, fits)) \
        == ([json.loads(fits)], [{"item": 1, "error": NOT_JSON}], 2)
    assert push("%s\n%s\n" % (fits, over)) \
        == ([json.loads(fits)], [{"item": 2, "error": NOT_JSON}], 2)


@pytest.mark.parametrize("middle", [
    "[" * 3000, '{"a":' * 3000, record(3000, "arrays", inner="1 2"),
    record(3000, "mixed", inner='"unfinished'), "[" * 3000 + "]" * 1500,
    record(300, "mixed", inner="1 2"), "[" * 300,
], ids=["open-arrays", "open-objects", "two-values", "open-string", "half-closed",
        "shallower-damage", "shallower-open"])
def test_a_damaged_line_is_one_refused_item_however_deep_the_damage_lies(middle,
                                                                        deep_decoder):
    told = []
    body = '{"n": 1}\n%s\n{"n": 2}\n' % middle
    assert push(body, told) == ([{"n": 1}, {"n": 2}], [{"item": 2, "error": NOT_JSON}], 3)
    assert told == [(2, "invalid_json", middle)]
    assert push(middle) == ([], [{"item": 1, "error": NOT_JSON}], 1)


def test_too_many_events_is_said_unless_the_body_is_deeper_than_every_decoder_reads(
        deep_decoder):
    many = ", ".join('{"n": %d}' % number for number in range(MAX_EVENTS))
    for over in (None, record(LIMIT + 1), record(REACH)):
        body = "[%s%s]" % (many, ", " + over if over else ', {"n": -1}')
        with pytest.raises(PushRejected) as refused:
            push(body)
        assert refused.value.status == 413
    # Deeper than that, a decoder that gives up never counts the events: it reads the
    # body line by line, and here that is one line.
    for over in (record(REACH + 2), record(3000)):
        assert push("[%s, %s]" % (many, over)) == ([], [{"item": 1, "error": NOT_JSON}], 1)


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-32"])
def test_a_deep_body_in_another_encoding_gets_the_same_answer_whatever_the_decoder(encoding):
    data = ('{"n": 1}\n%s\n{"n": 2}\n' % record(3000)).encode(encoding)

    def outcome():
        try:
            return parse_json_events(data)
        except PushRejected as err:
            return (err.status, err.code)

    before = sys.getrecursionlimit()
    as_it_is = outcome()
    sys.setrecursionlimit(20000)
    try:
        reading_deep = outcome()
    finally:
        sys.setrecursionlimit(before)
    assert as_it_is == reading_deep
    if isinstance(as_it_is[0], list):
        assert not [event for event in as_it_is[0] if "deep" in event]


# -- the Splunk HEC door ------------------------------------------------------------------


@pytest.mark.parametrize("shape", SHAPES)
def test_a_hec_event_at_the_limit_is_taken_and_one_level_more_is_refused(shape, deep_decoder):
    fits = record(LIMIT, shape)
    # The envelope is one level around the event.
    taken = parse_hec_events(('{"event": {"n": 1}}{"event": %s}' % fits).encode("utf-8"))
    assert [event.get("deep") for event in taken] == [None, json.loads(fits)["deep"]]
    for depth in (LIMIT + 1, REACH, 3000):
        body = '{"event": {"n": 1}}\n{"event": {"n": 2}}{"event": %s}{"event": {"n": 3}}' \
            % record(depth, shape)
        with pytest.raises(PushRejected) as refused:
            parse_hec_events(body.encode("utf-8"))
        assert (refused.value.status, refused.value.code) == (400, "invalid_request")
        assert refused.value.hec == {"text": "Invalid data format", "code": 6,
                                     "invalid-event-number": 2}


def test_a_hec_envelope_with_deep_fields_is_refused_too(deep_decoder):
    body = '{"event": {"n": 1}, "fields": %s}' % nested("objects", LIMIT + 1)
    with pytest.raises(PushRejected) as refused:
        parse_hec_events(body.encode("utf-8"))
    assert refused.value.hec["invalid-event-number"] == 0


def test_a_damaged_hec_event_is_invalid_data_however_deep_the_damage_lies(deep_decoder):
    for damaged in ("[" * 3000, record(3000, inner="1 2"), record(300, inner="1 2"), "{"):
        with pytest.raises(PushRejected) as refused:
            parse_hec_events(('{"event": {"n": 1}}{"event": %s' % damaged).encode("utf-8"))
        assert refused.value.hec == {"text": "Invalid data format", "code": 6,
                                     "invalid-event-number": 1}


def test_a_wide_hec_event_is_taken(deep_decoder):
    event = {"rows": [[number, {"n": number}] for number in range(3000)], "text": "[{" * 3000}
    taken = parse_hec_events(json.dumps({"event": event}).encode("utf-8"))
    assert taken[0]["rows"] == event["rows"] and taken[0]["text"] == event["text"]


# -- a line that may be JSON --------------------------------------------------------------


def test_a_json_line_is_an_object_no_deeper_than_the_limit(deep_decoder):
    assert json_line(record(LIMIT, "mixed")) == json.loads(record(LIMIT, "mixed"))
    for text in (record(LIMIT + 1, "mixed"), record(3000), record(3000, inner="1 2"),
                 '{"a":' * 3000 + "}"):
        assert json_line(text) is None
    assert json_line(json.dumps({"text": "[" * 5000})) == {"text": "[" * 5000}
