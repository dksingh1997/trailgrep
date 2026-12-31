"""A JSON file that opens with an array is read to its end, not to the first `]`.

What follows the array is read as well: another array (the pages of an API saved one
after another, `jq -c .Records` over several files, a second gzip member), objects on
lines of their own, or text that is neither, which is counted as bad records. A `]`
met on the line the reader resumes at after a damaged record does not end the file
either. A file is never done while part of it was neither ingested nor counted.
"""

import gzip
import io
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "cli"))

from cli_testlib import NOW, Cli  # noqa: E402

from trailgrep.ingest.formats import (REJECT_TEXT_CHARS, ParseStats,  # noqa: E402
                                      open_decompressed, parse_json_array, parse_records)

ARRAY_FORMATS = ["json_array", "auto", "cloudtrail"]
TWO_ARRAYS = '[{"n": 1}, {"n": 2}]\n[{"n": 3}, {"n": 4}]\n'
ARRAY_THEN_OBJECTS = '[{"n": 1}, {"n": 2}]\n{"n": 3}\n{"n": 4}\n'
DAMAGED_RECORD = ('[\n{"n": 1},\n{"n": 2, "tags": ["a", "b" oops\n]},\n'
                  '{"n": 3},\n{"n": 4}\n]\n')


def read(data, fmt):
    if not isinstance(data, bytes):
        data = data.encode("utf-8")
    stats = ParseStats()
    records = list(parse_records(io.BytesIO(data), fmt, "events.json", stats))
    return [record.get("n") for record in records], stats.bad_records


@pytest.mark.parametrize("fmt", ARRAY_FORMATS)
@pytest.mark.parametrize("text", [TWO_ARRAYS, ARRAY_THEN_OBJECTS,
                                  '[{"n": 1}, {"n": 2}][{"n": 3}, {"n": 4}]',
                                  '[{"n": 1}]\n[]\n[{"n": 2}, {"n": 3}]\n\n{"n": 4}'],
                         ids=["two arrays", "an array, then objects",
                              "two arrays on one line", "arrays, an empty one, an object"])
def test_what_follows_the_first_array_is_read(fmt, text):
    assert read(text, fmt) == ([1, 2, 3, 4], 0)


@pytest.mark.parametrize("fmt", ARRAY_FORMATS)
def test_one_damaged_record_of_an_array_does_not_end_the_file(fmt):
    numbers, bad = read(DAMAGED_RECORD, fmt)
    assert numbers == [1, 3, 4] and bad >= 1


@pytest.mark.parametrize("fmt", ARRAY_FORMATS)
def test_text_after_the_array_that_is_no_event_is_counted(fmt):
    assert read('[{"n": 1}]\nend of export, 1 row\n', fmt) == ([1], 1)
    # Values that are JSON and not objects: one bad record each.
    assert read('[{"n": 1}] 42 "done"\n', fmt) == ([1], 2)
    # A record after the text is still read.
    assert read('[{"n": 1}]\n-- page 2 --\n[{"n": 2}]\n', fmt) == ([1, 2], 1)


@pytest.mark.parametrize("fmt", ARRAY_FORMATS)
def test_a_byte_order_mark_before_each_array_is_skipped(fmt):
    """Two files that each start with a byte order mark, one appended to the other."""
    one = b"\xef\xbb\xbf" + b'[{"n": 1}, {"n": 2}]\n'
    two = b"\xef\xbb\xbf" + b'[{"n": 3}, {"n": 4}]\n'
    assert read(one + two, fmt) == ([1, 2, 3, 4], 0)


def test_an_array_in_each_of_two_gzip_members_is_read():
    data = b"".join(gzip.compress(json.dumps([{"n": first}, {"n": first + 1}]).encode())
                    for first in (1, 3))
    stats = ParseStats()
    stream = open_decompressed(io.BytesIO(data), "gzip")
    records = list(parse_records(stream, "auto", "events.json.gz", stats))
    assert ([record["n"] for record in records], stats.bad_records) == ([1, 2, 3, 4], 0)


@pytest.mark.parametrize("chunk_bytes", [1, 2, 3, 5, 7, 16, 21, 64])
def test_the_arrays_are_read_whole_however_the_input_is_cut(chunk_bytes):
    text = ('[{"n": 1}, {"n": 2}]\n\ufeff[{"n": 3}]\n{"n": 4}\n[\n{"n": 5}\n]\n'
            'not json\n[{"n": 6}]')
    stats = ParseStats()
    records = list(parse_json_array(io.BytesIO(text.encode("utf-8")), stats, chunk_bytes))
    assert ([record["n"] for record in records], stats.bad_records) == (
        [1, 2, 3, 4, 5, 6], 1)


def test_a_run_that_keeps_the_rejected_text_reads_the_file_to_its_end_too():
    """A connection's run is told of every bad record (`ParseStats.on_reject`). The
    file is read to its end in that run as in any other."""
    told = []
    stats = ParseStats()
    stats.on_reject = lambda *said: told.append(said[1])
    text = ('[\n{"n": 1},\n{"n": 2, "tags": oops},\n{"n": 3}\n]\n'
            '[{"n": 4}]\nend of export\n{"n": 5}\n')
    records = list(parse_records(io.BytesIO(text.encode("utf-8")), "json_array",
                                 "events.json", stats))
    assert [record["n"] for record in records] == [1, 3, 4, 5]
    assert stats.bad_records == 2 and len(told) == 2 and told[1] == "end of export"


def told_of(text, fmt):
    """Read `text` as a connection's run does, which is told of every bad record:
    `(numbers, bad records, how often it was told)`."""
    told = []
    stats = ParseStats()
    stats.on_reject = lambda *said: told.append(said[1])
    records = list(parse_records(io.BytesIO(text.encode("utf-8")), fmt, "events.json", stats))
    return [record.get("n") for record in records], stats.bad_records, len(told)


@pytest.mark.parametrize("fmt", ARRAY_FORMATS)
def test_a_damaged_record_on_a_long_line_does_not_end_the_file_in_such_a_run(fmt):
    """The text kept of a bad record ends at the end of its line or at a limit. Which
    of the two it was has no say in where the array ends."""
    pad = "x" * (REJECT_TEXT_CHARS + 500)
    text = ('[\n{"n": 1},\n{"n": 2, "tags": oops, "pad": "%s"},\n{"n": 3}\n]\n'
            '[{"n": 4}]\n' % (pad,))
    assert told_of(text, fmt) == ([1, 3, 4], 1, 1)


def test_the_array_of_a_wrapper_ends_at_its_bracket_in_such_a_run_too():
    """After a bad record that such a run was told of, the `]` of a wrapper's array is
    still its end: the wrapper that follows is opened, not taken for one event."""
    text = ('{"Records": [\n{"n": 1},\n{"n": 2, "tags": oops},\n{"n": 3}\n]}\n'
            '{"Records": [{"n": 4}]}\n')
    assert told_of(text, "cloudtrail") == ([1, 3, 4], 1, 1)


def test_what_was_one_bad_record_or_none_still_is():
    assert read('[{"n": 1}, {"n": 2}]\n', "json_array") == ([1, 2], 0)
    assert read('[\n{"n": 1},\n{"n": 2, "tags": oops},\n{"n": 3}\n]\n', "json_array") == (
        [1, 3], 1)
    # An element that is an array is one value that is not an object.
    assert read('[[{"n": 8}, {"n": 9}], {"n": 1}, 7]\n', "json_array") == ([1], 2)
    assert read("[]\n", "json_array") == ([], 0)
    assert read('{"Records": [{"n": 1}], "more": [1]}\n{"Records": [{"n": 2}]}\n',
                "cloudtrail") == ([1, 2], 0)
    assert read('[{"Records": [{"n": 1}]}]\n{"Records": [{"n": 2}]}\n', "cloudtrail") == (
        [1, 2], 0)


def trail_event(number):
    return {"eventVersion": "1.08", "eventTime": "2026-12-24T09:%02d:00Z" % number,
            "eventSource": "iam.amazonaws.com", "eventName": "CreateUser",
            "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.%d" % number,
            "eventID": "event-%d" % number}


def test_the_command_ingests_every_array_of_a_file(tmp_path):
    """A CloudTrail file with one array of events on each of two lines, and a line of
    text after them: four events are stored and the text is one bad record."""
    cli = Cli(tmp_path)
    text = "".join(json.dumps([trail_event(first), trail_event(first + 1)]) + "\n"
                   for first in (1, 3)) + "written by the export job\n"
    path = cli.write("trail/events.json", text)
    os.utime(path, (NOW - 1800, NOW - 1800))
    result = cli.run("ingest", str(tmp_path / "trail"), "--source", "aws:cloudtrail",
                     "--index", "trail", "--all-files", "--json")
    assert result.code == 0, result
    said = result.json()
    stored = sorted(event["sourceIPAddress"] for event in cli.engine.events("trail"))
    assert stored == ["203.0.113.%d" % number for number in (1, 2, 3, 4)]
    assert (said.get("events"), said.get("bad_records")) == (4, 1)
