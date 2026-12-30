"""A record nested too deep is refused the same way on every Python, in every format.

The readers used to refuse such a record only because the JSON decoder raised
RecursionError. Python 3.9 raises it near 950 levels; Python 3.12.16 reads 3,000 levels
without it, so there the same file kept a record that 3.9 refused, and six tests of
the formats failed. The limit is a number now (`TRAILGREP_JSON_MAX_DEPTH`, 128), and
what a reader does with a record past it does not depend on what the decoder did.

`deep_decoder` makes this Python behave like the one that reads further: with the
recursion limit raised, the decoder of 3.9 reads 3,000 levels too. Every test that
takes it runs both ways and must give the same answer.
"""

import io
import json
import sys

import pytest

from trailgrep.core import jsondepth
from trailgrep.ingest import formats, pipeline, transforms
from trailgrep.ingest.formats import ParseStats, detect_format, read_records

LIMIT = jsondepth.MAX_DEPTH
REACH = jsondepth.MOST_MAX_DEPTH      # as deep as every decoder reads
A, B = {"a": 1}, {"b": 2}
SHAPES = ["arrays", "objects", "mixed"]
METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}
# (format, everything on one line)
LAYOUTS = [("jsonl", False), ("json_concat", False), ("json_concat", True),
           ("json_array", False), ("json_array", True), ("cloudtrail", False),
           ("cloudtrail", True)]
LAYOUT_IDS = ["%s%s" % (fmt, "-one-line" if one_line else "") for fmt, one_line in LAYOUTS]
BY_LINE = [layout for layout in LAYOUTS if not layout[1]]
BY_LINE_IDS = [fmt for fmt, _ in BY_LINE]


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
    """A record that nests `depth` levels: an object, and the rest inside it."""
    return '{"deep": %s}' % nested(shape, depth - 1, inner)


def written(fmt, records, one_line=False):
    """The records as a file of the format."""
    gap = "" if one_line else "\n"
    if fmt == "jsonl":
        return "\n".join(records) + "\n"
    if fmt == "json_concat":
        return (" " if one_line else "\n").join(records) + gap
    if fmt == "json_array":
        return "[" + gap + ("," + gap).join(records) + gap + "]"
    assert fmt == "cloudtrail"
    return '{"Records": [' + gap + ("," + gap).join(records) + gap + "]}"


def read(data, fmt="auto", chunk=1 << 20):
    """`(records, bad record count, what the reject hook was told)`."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    stats = ParseStats()
    told = []
    stats.on_reject = lambda code, text, line, offset, cut: told.append(
        (code, line, offset, cut, text))
    records = list(read_records(io.BytesIO(data), fmt, "auto", "", stats, chunk_bytes=chunk))
    return records, stats.bad_records, told


def around(fmt, one_line, middle):
    return written(fmt, ['{"a": 1}', middle, '{"b": 2}'], one_line)


# -- the limit, in every format ---------------------------------------------------------


@pytest.mark.parametrize("fmt, one_line", LAYOUTS, ids=LAYOUT_IDS)
@pytest.mark.parametrize("shape", SHAPES)
def test_a_record_at_the_limit_is_read(fmt, one_line, shape, deep_decoder):
    middle = record(LIMIT, shape)
    records, bad, told = read(around(fmt, one_line, middle), fmt)
    assert records == [A, json.loads(middle), B]
    assert (bad, told) == (0, [])


@pytest.mark.parametrize("fmt, one_line", LAYOUTS, ids=LAYOUT_IDS)
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("depth", [LIMIT + 1, 300, REACH])
def test_a_record_past_the_limit_is_refused_alone(fmt, one_line, shape, depth, deep_decoder):
    # Every decoder reads a value this deep and says where it ends, so its neighbours
    # are read even when they are on the same line.
    records, bad, told = read(around(fmt, one_line, record(depth, shape)), fmt)
    assert records == [A, B]
    assert bad == 1 and [entry[0] for entry in told] == ["invalid_json"]


@pytest.mark.parametrize("fmt, one_line", BY_LINE, ids=BY_LINE_IDS)
@pytest.mark.parametrize("depth", [REACH + 1, 3000])
def test_a_record_deeper_than_every_decoder_reads_is_refused_and_the_next_line_is_read(
        fmt, one_line, depth, deep_decoder):
    for shape in SHAPES:
        records, bad, _ = read(around(fmt, one_line, record(depth, shape)), fmt)
        assert (records, bad) == ([A, B], 1)


@pytest.mark.parametrize("fmt", ["json_concat", "json_array", "cloudtrail"])
@pytest.mark.parametrize("depth", [REACH + 1, 3000])
def test_past_what_every_decoder_reads_the_rest_of_the_line_goes_with_the_record(
        fmt, depth, deep_decoder):
    # A decoder that gives up on the value cannot say where it ends, so the answer is
    # the one for damaged JSON, whichever decoder this is: reading resumes on the
    # next line. On one line there is none.
    records, bad, _ = read(around(fmt, True, record(depth)), fmt)
    assert (records, bad) == ([A], 1)
    # With a line after it, that line is read.
    text = around(fmt, True, record(depth))
    if fmt == "json_concat":
        records, bad, _ = read(text + '\n{"c": 3}\n', fmt)
        assert (records, bad) == ([A, {"c": 3}], 1)


@pytest.mark.parametrize("fmt, one_line", BY_LINE, ids=BY_LINE_IDS)
def test_a_depth_of_a_hundred_thousand_is_refused_as_before(fmt, one_line):
    records, bad, _ = read(around(fmt, one_line, record(100000)), fmt)
    assert (records, bad) == ([A, B], 1)


# -- the tests that failed on Python 3.12.16, with a decoder that reads deep --------------

DEEP = b'{"deep": ' + b"[" * 3000 + b"]" * 3000 + b"}"


@pytest.mark.parametrize("fmt", ["jsonl", "json_concat"])
def test_a_record_nested_too_deep_is_one_bad_record_and_the_rest_is_read(fmt, deep_decoder):
    data = b'{"a": 1}\n' + DEEP + b'\n{"b": 2}\n'
    assert read(data, fmt)[:2] == ([A, B], 1)
    assert read(data)[:2] == ([A, B], 1)             # the format is guessed


def test_a_too_deep_first_line_does_not_stop_the_format_being_guessed(deep_decoder):
    data = DEEP + b'\n{"a": 1}\n{"b": 2}\n'
    assert detect_format(data) == "json_concat"
    assert read(data)[:2] == ([A, B], 1)
    # One level past the limit is enough for that.
    data = record(LIMIT + 1).encode("utf-8") + b'\n{"a": 1}\n{"b": 2}\n'
    assert detect_format(data) == "json_concat"
    assert detect_format(record(LIMIT).encode("utf-8") + b'\n{"a": 1}\n') == "jsonl"


@pytest.mark.parametrize("fmt, data", [
    ("json_array", b'[\n{"a": 1},\n' + DEEP + b',\n{"b": 2}\n]'),
    ("cloudtrail", b'{"Records": [\n{"a": 1},\n' + DEEP + b',\n{"b": 2}\n]}'),
], ids=["json_array", "cloudtrail"])
def test_a_too_deep_element_is_skipped_and_reading_resumes_on_the_next_line(fmt, data,
                                                                            deep_decoder):
    assert read(data, fmt)[:2] == ([A, B], 1)


def test_a_too_deep_line_is_handed_to_the_reject_hook_with_its_line_number(deep_decoder):
    for deep in (DEEP.decode("ascii"), record(LIMIT + 1)):
        records, bad, told = read('{"a": 1}\n' + deep + '\n{"b": 2}\n', "jsonl")
        assert (records, bad) == ([A, B], 1)
        assert told == [("invalid_json", 2, None, False, deep)]


# -- what the reject hook is told ---------------------------------------------------------


@pytest.mark.parametrize("fmt", ["json_concat", "json_array", "cloudtrail"])
@pytest.mark.parametrize("one_line", [False, True], ids=["lines", "one-line"])
def test_the_reject_hook_gets_the_refused_value_and_where_it_starts(fmt, one_line,
                                                                    deep_decoder):
    deep = record(LIMIT + 1, "mixed")
    text = around(fmt, one_line, deep)
    _, bad, told = read(text, fmt)
    assert bad == 1
    assert told == [("invalid_json", None, text.index(deep), False, deep)]


@pytest.mark.parametrize("fmt", ["json_concat", "json_array", "cloudtrail"])
def test_the_reject_hook_gets_a_long_refused_value_cut(fmt, deep_decoder):
    for depth in (LIMIT + 1, 3000):
        deep = '{"pad": "%s", "deep": %s}' % ("x" * 70000, nested("arrays", depth))
        text = around(fmt, False, deep)
        records, bad, told = read(text, fmt)
        assert (records, bad) == ([A, B], 1)
        assert told == [("invalid_json", None, text.index(deep), True,
                         deep[:formats.REJECT_TEXT_CHARS])]


# -- what is not deep -------------------------------------------------------------------


@pytest.mark.parametrize("fmt, one_line", LAYOUTS, ids=LAYOUT_IDS)
def test_wide_records_and_brackets_inside_strings_are_read(fmt, one_line, deep_decoder):
    rows = [
        {"rows": [[number, {"n": number, "tags": ["a", "b"]}] for number in range(3000)]},
        {"text": "[" * 5000, "more": "{" * 5000 + "]" * 300},
        {"said": 'he said "[[[" and \\ then {{{ ' * 400, "[{": ['"[', '\\"{', "\\", "]" * 900]},
        {"log": nested("arrays", 5000), "again": json.dumps({"log": nested("mixed", 5000)})},
        {"wide": [[n] for n in range(2000)], "deep": json.loads(nested("mixed", LIMIT - 1))},
    ]
    texts = [json.dumps(row, ensure_ascii=bool(number % 2)) for number, row in enumerate(rows)]
    records, bad, told = read(written(fmt, texts, one_line), fmt)
    assert records == rows
    assert (bad, told) == (0, [])


@pytest.mark.parametrize("fmt, one_line", LAYOUTS, ids=LAYOUT_IDS)
def test_a_deep_value_after_a_wide_one_is_refused(fmt, one_line, deep_decoder):
    wide = json.dumps([[number, {"n": number}] for number in range(2000)])
    deep = '{"wide": %s, "deep": %s}' % (wide, nested("mixed", LIMIT))
    fits = '{"wide": %s, "deep": %s}' % (wide, nested("mixed", LIMIT - 1))
    records, bad, _ = read(written(fmt, ['{"a": 1}', deep, fits, '{"b": 2}'], one_line), fmt)
    assert records == [A, json.loads(fits), B]
    assert bad == 1


# -- windows and chunks -----------------------------------------------------------------


@pytest.mark.parametrize("fmt, one_line", BY_LINE, ids=BY_LINE_IDS)
@pytest.mark.parametrize("chunk", [7, 64, 1000, 4096])
@pytest.mark.parametrize("depth", [LIMIT, LIMIT + 1, 3000])
def test_a_chunk_boundary_inside_a_deep_value_changes_nothing(fmt, one_line, chunk, depth,
                                                             deep_decoder):
    middle = record(depth, "mixed")
    records, bad, _ = read(around(fmt, one_line, middle), fmt, chunk=chunk)
    if depth > LIMIT:
        assert (records, bad) == ([A, B], 1)
    else:
        assert (records, bad) == ([A, json.loads(middle), B], 0)


@pytest.mark.parametrize("fmt, one_line", LAYOUTS, ids=LAYOUT_IDS)
def test_a_window_too_large_to_copy_counts_the_brackets_the_other_way(fmt, one_line,
                                                                      monkeypatch,
                                                                      deep_decoder):
    monkeypatch.setattr(formats, "_MARKED_CHARS", 0)
    fits, over = record(LIMIT, "mixed"), record(LIMIT + 1, "mixed")
    wide = json.dumps({"rows": [[n, {"n": n}] for n in range(500)], "text": "[{" * 400})
    records, bad, _ = read(written(fmt, ['{"a": 1}', fits, over, wide, '{"b": 2}'], one_line),
                           fmt)
    assert records == [A, json.loads(fits), json.loads(wide), B]
    assert bad == 1


def test_many_deep_records_in_one_file_are_each_one_bad_record(deep_decoder):
    for fmt, one_line in LAYOUTS:
        texts = []
        for number in range(40):
            texts.append('{"n": %d}' % number)
            texts.append(record(LIMIT + 1 + number % 3, SHAPES[number % 3]))
        records, bad, _ = read(written(fmt, texts, one_line), fmt)
        assert records == [{"n": number} for number in range(40)], fmt
        assert bad == 40, fmt


# -- damaged and deep at once -------------------------------------------------------------


@pytest.mark.parametrize("fmt, one_line", BY_LINE, ids=BY_LINE_IDS)
@pytest.mark.parametrize("middle", [
    "[" * 3000,                                      # never closed
    '{"a":' * 3000,
    record(3000, "arrays", inner="1 2"),             # closed, with damage at the bottom
    record(3000, "mixed", inner='"unfinished'),
    "[" * 3000 + "]" * 1500,
    record(300, "mixed", inner="1 2"),               # damage that every decoder meets
    record(LIMIT + 1, "arrays", inner="nope"),
], ids=["open-arrays", "open-objects", "two-values", "open-string", "half-closed",
        "shallower-damage", "one-past-the-limit"])
def test_a_damaged_line_is_one_bad_record_however_deep_the_damage_lies(fmt, one_line, middle,
                                                                       deep_decoder):
    # A decoder that stops at 950 levels never reaches damage below them; one that
    # reads 3,000 does. The records before and after are read all the same.
    records, bad, _ = read(around(fmt, one_line, middle), fmt)
    assert (records, bad) == ([A, B], 1)


@pytest.mark.parametrize("fmt", ["json_concat", "json_array", "cloudtrail"])
def test_damage_deeper_than_every_decoder_reads_takes_the_line_and_no_more(fmt, deep_decoder):
    damaged = record(3000, "mixed", inner="1 2")
    lines = ['{"a": 1}', damaged + ' {"lost": 1}', '{"b": 2}']
    if fmt != "json_concat":
        lines[1] = damaged + ', {"lost": 1}'
    records, bad, told = read(written(fmt, lines), fmt)
    assert (records, bad) == ([A, B], 1)
    assert told[0][4].startswith('{"deep": {"a":[{"a":[')


def test_brackets_that_never_close_do_not_take_what_follows_them(deep_decoder):
    # The decoder that reads deep takes the next line for an element of the innermost
    # array and fails at the end of the input. The answer is still the line's own.
    text = '{"a": 1}\n' + "[" * 3000 + '\n{"b": 2}\n{"c": 3}\n'
    for chunk in (1 << 20, 4096, 64):
        assert read(text, "json_concat", chunk)[:2] == ([A, B, {"c": 3}], 1)
        assert read(text, "jsonl", chunk)[:2] == ([A, B, {"c": 3}], 1)
    # Fewer of them than every decoder reads are damage that every decoder meets, where
    # the input ends: what follows them is theirs, as it always was.
    text = '{"a": 1}\n' + "[" * 300 + '\n{"b": 2}\n{"c": 3}\n'
    assert read(text, "json_concat")[:2] == ([A], 1)
    assert read(text, "jsonl")[:2] == ([A, B, {"c": 3}], 1)


# -- a wrapper object, and bytes that are not UTF-8 --------------------------------------


def test_a_wrapper_on_a_line_is_measured_with_its_records(deep_decoder):
    # A line of JSON lines is one value: the wrapper and its array are two of its levels.
    fits = '{"records": [%s, {"n": 1}]}' % record(LIMIT - 2)
    over = '{"records": [%s, {"n": 1}]}' % record(LIMIT - 1)
    data = (fits + "\n" + over + '\n{"b": 2}\n').encode("utf-8")
    stats = ParseStats()
    records = list(read_records(io.BytesIO(data), "jsonl", stats=stats, unwrap=["records"]))
    assert records == [json.loads(record(LIMIT - 2)), {"n": 1}, B]
    assert stats.bad_records == 1
    # Read element by element, each record is measured alone.
    for fmt in ("json_array", "cloudtrail"):
        records, bad, _ = read(written(fmt, [record(LIMIT), '{"n": 1}']), fmt)
        assert (records, bad) == ([json.loads(record(LIMIT)), {"n": 1}], 0)


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-32"])
@pytest.mark.parametrize("fmt", ["jsonl", "json_concat", "json_array", "cloudtrail", "auto"])
def test_a_deep_file_in_another_encoding_reads_the_same_whatever_the_decoder(encoding, fmt):
    # The readers take UTF-8. What they make of other bytes is theirs to say, and it
    # must not be the decoder's.
    data = around("jsonl", False, record(3000)).encode(encoding)

    def outcome():
        try:
            return read(data, fmt)
        except formats.FormatError as err:
            return str(err)

    before = sys.getrecursionlimit()
    as_it_is = outcome()
    sys.setrecursionlimit(20000)
    try:
        reading_deep = outcome()
    finally:
        sys.setrecursionlimit(before)
    assert as_it_is == reading_deep
    if not isinstance(as_it_is, str):
        assert not [found for found in as_it_is[0] if "deep" in found or "a" in found]


# -- JSON kept as text inside a field -----------------------------------------------------


def test_json_text_nested_too_deep_in_a_wrapper_field_is_not_counted_as_wrapped(deep_decoder):
    stats = pipeline.ObjectStats()
    assert pipeline._wrapped({"log": record(LIMIT)}, stats) is True
    assert stats.wrapped_json == 1
    for text in (record(LIMIT + 1), record(3000), record(3000, "mixed", inner="1 2"),
                 '{"a":' * 3000 + "}"):
        assert pipeline._wrapped({"log": text}, stats) is False
    assert stats.wrapped_json == 1


@pytest.mark.parametrize("spec, event, room", [
    ({"type": "parse_json_fields", "fields": ["m"]}, lambda text: {"m": text}, LIMIT - 1),
    ({"type": "parse_json_fields", "fields": ["a.m"]}, lambda text: {"a": {"m": text}},
     LIMIT - 2),
    ({"type": "parse_json_fields", "fields": "*"}, lambda text: {"m": text}, LIMIT - 1),
    ({"type": "parse_json_fields", "fields": "*"}, lambda text: {"a": {"m": text}},
     LIMIT - 2),
], ids=["field", "nested-field", "every-field", "every-nested-field"])
def test_json_text_in_a_field_may_nest_as_deep_as_the_event_has_room_for(spec, event, room,
                                                                         deep_decoder):
    steps = transforms.compile_steps([spec])

    def depth_of(value):
        if isinstance(value, dict):
            return 1 + max([depth_of(child) for child in value.values()] or [0])
        if isinstance(value, list):
            return 1 + max([depth_of(child) for child in value] or [0])
        return 0

    for shape in SHAPES:
        fits = nested(shape, room)
        parsed = transforms.apply_steps(steps, event(fits), METADATA)
        assert parsed == event(json.loads(fits))
        assert depth_of(parsed) == LIMIT            # the event is as deep as one may be
        for text in (nested(shape, room + 1), nested(shape, 3000),
                     nested(shape, 3000, inner="1 2"), "[" * 3000):
            assert transforms.apply_steps(steps, event(text), METADATA) == event(text)
