"""How deep JSON from outside may nest is one number, the same on every Python.

The decoder of the standard library stops at a depth of its own, and where that is
depends on the interpreter: Python 3.9 gives up near 950 levels, Python 3.12.16 reads
3,000. Code that refused a value "nested too deep" only by catching the decoder's
RecursionError therefore accepted on one what it refused on the other. `jsondepth`
gives the limit a number and checks it itself.

`deep_decoder` makes this Python behave like the one that reads further: with the
recursion limit raised, the decoder of 3.9 reads 3,000 levels too. A test that takes it
runs both ways and must give the same answer.
"""

import json
import os
import random
import subprocess
import sys

import pytest

from trailgrep.core import jsondepth
from trailgrep.core.jsondepth import (DEFAULT_MAX_DEPTH, LEAST_MAX_DEPTH, MOST_MAX_DEPTH,
                                      TooDeep, brackets, check, configured, exceeds, is_deep,
                                      loads, opened, raw_decode, too_deep)

LIMIT = jsondepth.MAX_DEPTH
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "src")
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


def measured(value):
    """How deep a decoded value nests, counted the plain way."""
    if isinstance(value, dict):
        return 1 + max([measured(child) for child in value.values()] or [0])
    if isinstance(value, list):
        return 1 + max([measured(child) for child in value] or [0])
    return 0


# -- what depth is ----------------------------------------------------------------------


@pytest.mark.parametrize("text, depth", [
    ("1", 0), ('"a"', 0), ("null", 0), ("true", 0), ("-1.5e3", 0),
    ("[]", 1), ("{}", 1), ("[1, 2, 3]", 1), ('{"a": 1, "b": "x"}', 1),
    ('{"a": [1]}', 2), ("[[], [[]]]", 3), ('{"a": {"b": {"c": 1}}, "d": [1, [2]]}', 3),
    ('[{"a": [{"b": []}]}, 1]', 5),
])
def test_depth_counts_arrays_and_objects(text, depth):
    value = json.loads(text)
    assert measured(value) == depth
    assert opened(text) == depth
    assert not too_deep(value, depth) and not exceeds(text, limit=depth)
    assert loads(text, depth) == value
    if depth:
        assert too_deep(value, depth - 1)
        # `exceeds` counts the brackets first, so it is asked about text that has more
        # of them than the limit: the same value many times over.
        many = "[" + ", ".join([text] * 40) + "]"
        assert not exceeds(many, limit=depth + 1) and exceeds(many, limit=depth)
        assert is_deep(text, value, limit=depth - 1) and not is_deep(text, value, limit=depth)
        with pytest.raises(TooDeep):
            loads(many, depth)


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("form", ["str", "bytes", "bytearray"])
def test_at_the_limit_is_accepted_and_one_level_more_is_refused(shape, form):
    make = {"str": str, "bytes": lambda text: text.encode("utf-8"),
            "bytearray": lambda text: bytearray(text.encode("utf-8"))}[form]
    fits, over = nested(shape, LIMIT), nested(shape, LIMIT + 1)
    assert measured(json.loads(fits)) == LIMIT and measured(json.loads(over)) == LIMIT + 1
    assert loads(make(fits)) == json.loads(fits)
    assert not exceeds(make(fits))
    assert exceeds(make(over))
    with pytest.raises(TooDeep) as refused:
        loads(make(over))
    assert str(LIMIT) in str(refused.value)
    check(make(fits), json.loads(fits))
    with pytest.raises(TooDeep):
        check(make(over), json.loads(over))


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("limit", [1, 2, 7, 8, 31, 32, 127, 128, 129, 300, 512])
def test_every_way_of_asking_agrees_at_every_limit(shape, limit):
    for depth in (limit - 1, limit, limit + 1, limit + 2):
        text = nested(shape, depth)
        value = json.loads(text)
        want = depth > limit
        assert too_deep(value, limit) is want
        assert is_deep(text, value, limit=limit) is want
        assert is_deep(text.encode("utf-8"), value, limit=limit) is want
        assert exceeds(text, limit=limit) is want
        assert (opened(text) > limit) is want
        if want:
            with pytest.raises(TooDeep):
                loads(text, limit)
        else:
            assert loads(text, limit) == value


def test_too_deep_is_the_error_the_decoder_raises_so_one_except_answers_both():
    assert issubclass(TooDeep, RecursionError)
    try:
        loads(nested("arrays", LIMIT + 1))
    except RecursionError as err:
        assert isinstance(err, TooDeep)
    else:
        pytest.fail("a value one level past the limit was accepted")


# -- what does not count -----------------------------------------------------------------


@pytest.mark.parametrize("text", [
    json.dumps({"a": "[" * 5000}),
    json.dumps({"a": "{" * 5000 + "]" * 300}),
    json.dumps({"[{": 'he said "[[[" and \\ then {{{ ' * 400}),
    json.dumps({"a": ['"[', '\\"{', "\\", '\\\\"[', "]" * 900, "\u00e9[\u65e5{"] * 60},
               ensure_ascii=False),
    json.dumps({"a": ["\\u005c", "\"", "\\\"", "[\\", "\\[", "\n[\t{"] * 200}),
    '{"a": "\\u005c", "b": "\\u0022[[[[\\u0022", "c": ["' + "[" * 3000 + '"]}',
], ids=["open", "both", "quotes", "escapes", "more-escapes", "written-escapes"])
def test_brackets_and_quotes_inside_strings_never_count(text):
    value = json.loads(text)
    depth = measured(value)
    assert depth <= 3 and brackets(text) > LIMIT
    assert loads(text) == value and loads(text.encode("utf-8")) == value
    assert not exceeds(text) and not exceeds(text.encode("utf-8"))
    assert opened(text) == depth
    assert not is_deep(text, value, limit=depth) and is_deep(text, value, limit=depth - 1)


def test_a_wide_record_with_thousands_of_brackets_is_accepted():
    record = {"rows": [[number, {"n": number, "tags": ["a", "b"]}] for number in range(3000)]}
    text = json.dumps(record)
    assert brackets(text) > 9000 and measured(record) == 5
    assert loads(text) == record
    assert not exceeds(text) and not exceeds(text, limit=5) and exceeds(text, limit=4)


@pytest.mark.parametrize("shape", SHAPES)
def test_a_deep_value_after_a_wide_one_is_found(shape):
    wide = json.dumps([[number, {"n": number}] for number in range(2000)])
    fits = '{"wide": %s, "deep": %s}' % (wide, nested(shape, LIMIT - 1))
    over = '{"wide": %s, "deep": %s}' % (wide, nested(shape, LIMIT))
    assert loads(fits) == json.loads(fits)
    with pytest.raises(TooDeep):
        loads(over)
    # And before it, and in the middle of it.
    for text in ('{"deep": %s, "wide": %s}' % (nested(shape, LIMIT), wide),
                 '[%s, %s, %s]' % (wide, nested(shape, LIMIT), wide)):
        assert exceeds(text)
        with pytest.raises(TooDeep):
            loads(text)


def test_json_written_inside_a_string_is_only_text(deep_decoder):
    inner = nested("arrays", 5000)
    text = json.dumps({"log": inner, "again": json.dumps({"log": inner})})
    assert loads(text) == {"log": inner, "again": json.dumps({"log": inner})}
    assert not exceeds(text)


# -- the same answer whatever the decoder does --------------------------------------------


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("form", ["str", "bytes"])
def test_a_depth_of_three_thousand_is_refused_whether_the_decoder_reads_it_or_not(
        shape, form, deep_decoder):
    text = nested(shape, 3000)
    data = text if form == "str" else text.encode("utf-8")
    with pytest.raises(RecursionError):
        loads(data)
    assert exceeds(data)
    if deep_decoder:
        # The decoder did read it: the refusal is the limit's own.
        assert measured_iteratively(json.loads(text)) == 3000
        with pytest.raises(TooDeep):
            loads(data)


def measured_iteratively(value):
    depth = 0
    level = [value]
    while level:
        level = [child for node in level
                 for child in (node.values() if isinstance(node, dict) else node)
                 if isinstance(child, (dict, list))]
        depth += 1
    return depth


@pytest.mark.parametrize("shape", SHAPES)
def test_a_depth_of_a_hundred_thousand_is_refused_as_before(shape):
    text = nested(shape, 100000)
    with pytest.raises(RecursionError):
        loads(text)
    with pytest.raises(RecursionError):
        loads(text.encode("utf-8"))
    assert exceeds(text)
    with pytest.raises(RecursionError):
        raw_decode(json.JSONDecoder(), text)


@pytest.mark.parametrize("text", [
    '{"a": [1, 2,, 3]}', "[1, 2", '{"a": ', "", "nope", '{"a": "unfinished',
    "[" + "[1]," * 500 + "x]",                 # more brackets than the limit, none deep
    "[" * LIMIT,                               # as deep as may be, and never closed
    "[1,, " + nested("arrays", 3000) + "]",    # the damage comes before the depth
], ids=["comma", "open", "cut", "empty", "word", "string", "wide", "at-the-limit", "early"])
def test_damaged_text_is_reported_as_damaged(text, deep_decoder):
    with pytest.raises(json.JSONDecodeError):
        loads(text)
    with pytest.raises(json.JSONDecodeError):
        loads(text.encode("utf-8"))
    assert not exceeds(text)


@pytest.mark.parametrize("text", [
    "[" * (LIMIT + 1),
    "[" * 3000,
    '{"a":' * 3000,
    "[" * (LIMIT + 1) + "x" + "]" * (LIMIT + 1),
    nested("mixed", 3000, inner="1 2"),
    nested("arrays", LIMIT + 1, inner='"unfinished'),
    "[" * 3000 + "]" * 1500,
    nested("objects", 3000) + "}}}",
], ids=["one-past", "arrays", "objects", "word", "two-values", "string", "half-closed",
        "closed-too-often"])
def test_damage_deeper_than_the_limit_is_too_deep_on_every_python(text, deep_decoder):
    # A decoder that stops at 950 levels never reaches the damage and says "too deep";
    # one that reads 3,000 reaches it and says "not JSON". The answer is the first.
    with pytest.raises(RecursionError):
        loads(text)
    with pytest.raises(RecursionError):
        loads(text.encode("utf-8"))
    with pytest.raises(RecursionError):
        raw_decode(json.JSONDecoder(), "  " + text, 2)
    assert exceeds(text)


# -- bytes ------------------------------------------------------------------------------


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be",
                                      "utf-32", "utf-32-le"])
@pytest.mark.parametrize("shape", SHAPES)
def test_bytes_in_every_encoding_json_may_come_in(encoding, shape):
    # U+5B5B and U+7B7D are letters whose bytes in UTF-16 are those of brackets.
    wide = json.dumps({"names": ["\u5b5b\u7b7d\u5d22 %d" % number for number in range(400)]},
                      ensure_ascii=False)
    fits = '{"w": %s, "deep": %s}' % (wide, nested(shape, LIMIT - 1))
    over = '{"w": %s, "deep": %s}' % (wide, nested(shape, LIMIT))
    assert loads(fits.encode(encoding)) == json.loads(fits)
    assert not exceeds(fits.encode(encoding))
    assert exceeds(over.encode(encoding))
    with pytest.raises(TooDeep):
        loads(over.encode(encoding))
    assert brackets(over.encode(encoding)) >= brackets(over)


def test_the_span_asked_about_is_the_only_one_looked_at():
    deep, flat = nested("arrays", LIMIT + 1), '{"a": [1, 2]}'
    text = deep + flat + deep
    start, end = len(deep), len(deep) + len(flat)
    assert not exceeds(text, start, end) and exceeds(text, 0, start) and exceeds(text, end)
    assert brackets(text, start, end) == 2
    data = text.encode("utf-8")
    assert not exceeds(data, start, end) and exceeds(data, 0, start)
    decoder = json.JSONDecoder()
    assert raw_decode(decoder, text, start) == ({"a": [1, 2]}, end)
    for position in (0, end):
        with pytest.raises(TooDeep):
            raw_decode(decoder, text, position)
    assert raw_decode(decoder, nested("objects", 6) + " tail", 0, 6)[1] == len(nested("objects", 6))
    with pytest.raises(TooDeep):
        raw_decode(decoder, nested("objects", 6) + " tail", 0, 5)


@pytest.mark.parametrize("copied", [0, 10, 4 << 20])
def test_the_brackets_are_counted_the_same_in_one_pass_and_in_two(copied, monkeypatch):
    # A text up to `_COPIED` long is counted in a copy, a longer one as it lies.
    monkeypatch.setattr(jsondepth, "_COPIED", copied)
    for text in ("", "1", "[", "{", '{"a": [1, {"b": []}], "c": "[{"}', "]}" * 7,
                 "caf\u00e9 [\u65e5{", "\U0001f600[{[", nested("mixed", 40)):
        want = sum(1 for letter in text if letter in "[{")
        assert brackets(text) == want
        assert brackets(text.encode("utf-8")) == brackets(bytearray(text, "utf-8")) == want
        assert brackets(text, 0, len(text)) == brackets(text, 0) == want
        for start, end in ((1, None), (0, len(text) - 1), (2, 5)):
            part = text[start:end]
            assert brackets(text, start, end) == sum(1 for letter in part if letter in "[{")
    text = '{"a": [1, {"b": []}]}'
    assert brackets(text) == 4 and text == '{"a": [1, {"b": []}]}'     # the text is not changed
    data = bytearray(text, "utf-8")
    assert brackets(data) == 4 and data == bytearray(text, "utf-8")


# -- the two ways of looking ---------------------------------------------------------------


def test_the_brackets_of_the_text_and_the_walk_of_the_value_always_agree():
    chooser = random.Random(54)
    texts = ["plain", 'q"[{]}\\', "[[[[", "]]]]", "}{", 'x\\"y', "\\", "", "caf\u00e9 [\u65e5]",
             "\\\\", '\\"', "\\u005c\"", "\ud83d\ude00{"]

    def build(depth):
        pick = chooser.random()
        if depth <= 0 or pick < 0.25:
            return chooser.choice(texts + [1, None, True, 2.5])
        if pick < 0.6:
            return [build(depth - 1) for _ in range(chooser.randint(0, 3))]
        return {chooser.choice(texts) + str(n): build(depth - 1)
                for n in range(chooser.randint(0, 3))}

    for number in range(4000):
        value = build(chooser.randint(0, 9))
        text = json.dumps(value, ensure_ascii=bool(number % 2),
                          indent=1 if number % 3 == 0 else None)
        depth = measured(value)
        assert opened(text) == depth
        for limit in (1, 2, 3, 5, 8):
            want = depth > limit
            assert too_deep(value, limit) is want
            assert is_deep(text, value, limit=limit) is want, text
            data = text.encode("utf-8", "surrogatepass")     # a lone surrogate is text too
            assert jsondepth._by_brackets(data, limit) in (want, None), text


def test_brackets_alone_settle_a_wide_record_and_the_walk_takes_the_rest():
    wide = json.dumps([[number, {"n": [number]}] for number in range(2000)]).encode("utf-8")
    assert jsondepth._by_brackets(wide, LIMIT) is False
    assert jsondepth._by_brackets(wide, 4) is False and jsondepth._by_brackets(wide, 3) is True
    # Towers of brackets side by side take a pass for every level: more work than the
    # text is long, so it is the walk that answers. Both say the same.
    towers = ("[" + ",".join([nested("arrays", 100)] * 400) + "]")
    assert jsondepth._by_brackets(towers.encode("utf-8"), LIMIT) is None
    value = json.loads(towers)
    assert not is_deep(towers, value) and is_deep(towers, value, limit=100)
    assert not exceeds(towers) and exceeds(towers, limit=100)


def test_a_value_that_shares_its_parts_or_holds_itself_ends():
    shared = []
    for _ in range(60):
        shared = [shared, shared, {"again": shared}]
    assert not too_deep(shared, 200)
    assert too_deep(shared, 60)
    loop = []
    loop.append({"me": loop})
    assert too_deep(loop, 500)


def test_how_deep_text_goes_is_counted_without_decoding_it():
    # What a decoder has open when it meets the damage, which is where the text ends.
    assert opened("[" * 100000) == 100000
    assert opened('{"a": [1, {"b": "]]]]"}, [[') == 4
    assert opened('[[1], [2, [3]], "[[[[[[') == 3
    assert opened('[{"a": "\\\\"}, ["\\\\\\\\", ["never closed [[[[') == 3
    assert opened('[{"a": "\\"]]"}, ["\\\\\\"[[[", [1') == 3
    assert opened('[[[[ "x" ]]]] [') == 4 and opened("]]]] [[") == 2 and opened("") == 0
    text = nested("mixed", 5000, inner='"]}"')
    assert opened(text) == 5000 and opened(text, 0, 4000) == 1333
    assert opened(text + nested("arrays", 7), len(text)) == 7


# -- the setting -----------------------------------------------------------------------


@pytest.mark.parametrize("text, found", [
    (None, 128), ("", 128), ("   ", 128), ("128", 128), ("64", 64), (" 200 ", 200),
    ("8", 8), ("512", 512),
    ("7", 8), ("0", 8), ("-5", 8), ("513", 512), ("100000", 512),
    ("abc", 128), ("12.5", 128), ("1e3", 128), ("0x40", 128), ("12 8", 128),
])
def test_the_setting_is_a_whole_number_in_its_range_or_the_default(text, found):
    environ = {} if text is None else {jsondepth.VARIABLE: text}
    assert configured(environ) == found


def test_the_range_and_the_default():
    assert (LEAST_MAX_DEPTH, DEFAULT_MAX_DEPTH, MOST_MAX_DEPTH) == (8, 128, 512)
    assert jsondepth.VARIABLE == "TRAILGREP_JSON_MAX_DEPTH"
    assert LEAST_MAX_DEPTH <= jsondepth.MAX_DEPTH <= MOST_MAX_DEPTH
    # Well under where the decoder of Python 3.9 stops by itself, so that it is the
    # limit that decides and not the interpreter.
    assert json.loads(nested("mixed", MOST_MAX_DEPTH + 100)) is not None


PROGRAM = r"""
import io, json, sys
from trailgrep.core import jsondepth
from trailgrep.ingest.formats import ParseStats, read_records
from trailgrep.connections.receivers import parse_json_events
from trailgrep.api import ApiError, Request

def nested(depth):
    return '{"a":' * depth + "1" + "}" * depth

def kept(depth):
    stats = ParseStats()
    data = (nested(depth) + "\n").encode("utf-8")
    return len(list(read_records(io.BytesIO(data), "jsonl", stats=stats))), stats.bad_records

def body(depth):
    request = Request.build("POST", "/v1/things", body=nested(depth).encode("utf-8"),
                            headers={"content-type": "application/json"})
    try:
        request.json()
    except ApiError as err:
        return err.message
    return "read"

limit = jsondepth.MAX_DEPTH
print(json.dumps({"limit": limit, "file": [kept(limit), kept(limit + 1)],
                  "push": [len(parse_json_events(nested(depth).encode("utf-8"))[0])
                           for depth in (limit, limit + 1)],
                  "api": [body(limit), body(limit + 1)]}))
"""


def test_the_variable_sets_the_limit_of_a_program():
    settings = [("10", 10), ("300", 300), (None, 128), ("nonsense", 128), ("4", 8),
                ("9000", 512)]
    started = []
    for setting, limit in settings:     # side by side: each is a Python that starts
        environ = dict(os.environ, PYTHONPATH=SRC)
        environ.pop(jsondepth.VARIABLE, None)
        if setting is not None:
            environ[jsondepth.VARIABLE] = setting
        started.append((setting, limit, subprocess.Popen(
            [sys.executable, "-c", PROGRAM], env=environ, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, universal_newlines=True)))
    for setting, limit, process in started:
        out, err = process.communicate(timeout=300)
        assert process.returncode == 0, (setting, err)
        told = json.loads(out)
        assert told["limit"] == limit, setting
        assert told["file"] == [[1, 0], [0, 1]], setting
        assert told["push"] == [1, 0], setting
        assert told["api"][0] == "read" and "nested too deep" in told["api"][1], setting
