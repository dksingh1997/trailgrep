import gzip
import io
import json
import sys
import types
from datetime import date, datetime, timezone
from decimal import Decimal

import pytest

from trailgrep.ingest.formats import (
    FormatError,
    ParseStats,
    detect_compression,
    detect_format,
    open_decompressed,
    parse_records,
    read_records,
)

# Small chunk sizes put a chunk boundary inside every record, string and character.
CHUNKS = [1, 3, 7, 64, 1 << 20]

RECORDS = [
    {"n": number, "name": "caf\u00e9 \u65e5\u672c\u8a9e " * (number % 4),
     "nested": {"list": [1, 2.5, True, None, {"deep": "x"}]}, "text": 'quote " and \\ slash'}
    for number in range(60)
]


def read(data, fmt="auto", compression="auto", key="", chunk=1 << 20):
    """Parse bytes and return `(records, bad record count, raw byte count)`."""
    stats = ParseStats()
    records = list(read_records(io.BytesIO(data), fmt, compression, key, stats, chunk_bytes=chunk))
    return records, stats.bad_records, stats.raw_bytes


def as_jsonl(records):
    return "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records).encode("utf-8")


# -- decompression ---------------------------------------------------------------------


def test_detect_compression_by_magic_bytes():
    assert detect_compression(gzip.compress(b"x")) == "gzip"
    assert detect_compression(b"\x28\xb5\x2f\xfd....") == "zstd"
    assert detect_compression(b'{"a": 1}') == "none"
    assert detect_compression(b"") == "none"


@pytest.mark.parametrize("compression", ["gzip", "auto"])
def test_gzip_is_decompressed_as_a_stream(compression):
    data = as_jsonl(RECORDS)
    stream = open_decompressed(io.BytesIO(gzip.compress(data)), compression)
    assert stream.read(10) == data[:10]
    assert stream.read() == data[10:]


def test_gzip_with_several_members_is_read_to_the_end():
    first, second = as_jsonl(RECORDS[:5]), as_jsonl(RECORDS[5:9])
    records, bad, raw = read(gzip.compress(first) + gzip.compress(second), "jsonl")
    assert records == RECORDS[:9] and bad == 0 and raw == len(first) + len(second)


@pytest.mark.parametrize("compression", ["none", "auto"])
def test_uncompressed_data_passes_through(compression):
    data = as_jsonl(RECORDS[:3])
    assert open_decompressed(io.BytesIO(data), compression).read() == data


def test_auto_handles_objects_shorter_than_the_magic():
    assert open_decompressed(io.BytesIO(b"ab"), "auto").read() == b"ab"
    assert open_decompressed(io.BytesIO(b""), "auto").read() == b""


def test_explicit_none_does_not_decompress_gzip_bytes():
    data = gzip.compress(b"hello")
    assert open_decompressed(io.BytesIO(data), "none").read() == data


def test_unknown_compression_is_an_error():
    with pytest.raises(FormatError, match="unknown compression"):
        open_decompressed(io.BytesIO(b""), "lz4")


def test_zstd_round_trip_or_clear_error():
    try:
        import zstandard
    except ImportError:
        for compression in ("zstd", "auto"):
            with pytest.raises(FormatError, match="zstandard"):
                open_decompressed(io.BytesIO(b"\x28\xb5\x2f\xfd rest"), compression)
        return
    data = as_jsonl(RECORDS)
    packed = zstandard.ZstdCompressor().compress(data)
    assert read(packed, "jsonl", "auto")[0] == RECORDS
    assert read(packed, "jsonl", "zstd", chunk=7)[0] == RECORDS


def test_gzip_members_may_be_padded_with_zero_bytes():
    packed = (gzip.compress(b'{"a": 1}\n') + b"\x00" * 9 + gzip.compress(b"")
              + gzip.compress(b'{"a": 2}\n') + b"\x00" * 600)
    assert read(packed, "jsonl")[:2] == ([{"a": 1}, {"a": 2}], 0)


def test_gzip_output_far_larger_than_its_input_is_read_in_bounded_pieces():
    packed = gzip.compress(b" " * 30_000_000 + b'{"a": 1}\n')
    stream = open_decompressed(io.BytesIO(packed), "gzip")
    total, largest = 0, 0
    while True:
        piece = stream.read(1 << 16)
        if not piece:
            break
        total += len(piece)
        largest = max(largest, len(piece))
    assert total == 30_000_009 and largest <= 1 << 16


class SlowStream(io.BytesIO):
    """Returns one byte per read, like the worst possible network stream."""

    def read(self, size=-1):
        return io.BytesIO.read(self, 1 if size is None or size < 0 or size > 1 else size)


@pytest.mark.parametrize("fmt", ["auto", "jsonl", "json_array", "json_concat", "cloudtrail"])
def test_streams_that_return_short_reads(fmt):
    shapes = {"jsonl": as_jsonl(RECORDS[:5]), "json_array": json.dumps(RECORDS[:5]).encode(),
              "json_concat": json.dumps(RECORDS[:5][0]).encode() * 5,
              "cloudtrail": json.dumps({"Records": RECORDS[:5]}).encode()}
    for name, data in shapes.items():
        if fmt not in ("auto", name):
            continue
        expected = [RECORDS[0]] * 5 if name == "json_concat" else RECORDS[:5]
        for packed in (data, gzip.compress(data)):
            stats = ParseStats()
            assert list(read_records(SlowStream(packed), fmt, stats=stats)) == expected
            assert (stats.bad_records, stats.raw_bytes) == (0, len(data))


def damaged(data):
    """A gzip stream cut off in the middle."""
    packed = gzip.compress(data, compresslevel=1)
    return packed[:len(packed) // 2]


@pytest.mark.parametrize("fmt,encode", [
    ("jsonl", as_jsonl),
    ("auto", as_jsonl),
    ("json_array", lambda records: json.dumps(records).encode("utf-8")),
    ("json_concat", lambda records: "".join(json.dumps(r) for r in records).encode("utf-8")),
    ("cloudtrail", lambda records: json.dumps({"Records": records}).encode("utf-8")),
    ("auto", lambda records: json.dumps({"Records": records}).encode("utf-8")),
])
@pytest.mark.parametrize("count", [40, 4000])
def test_damaged_gzip_yields_the_readable_records_then_raises(fmt, encode, count):
    wanted = [{"n": number, "pad": "p%05d" % (number * 7919 % 100000)} for number in range(count)]
    records = []
    with pytest.raises(EOFError):
        for record in read_records(io.BytesIO(damaged(encode(wanted))), fmt):
            records.append(record)
    assert records == wanted[:len(records)]
    # Nearly everything that was decompressed is recovered, not just whole chunks.
    assert len(records) > count * 0.3


def test_damaged_gzip_text_and_csv():
    lines = b"".join(b"line %05d\n" % number for number in range(2000))
    for fmt in ("text", "csv"):
        records = []
        with pytest.raises(EOFError):
            for record in read_records(io.BytesIO(damaged(lines)), fmt):
                records.append(record)
        assert len(records) > 500


def test_corrupt_gzip_raises():
    packed = bytearray(gzip.compress(as_jsonl(RECORDS)))
    packed[-5] ^= 0xFF  # break the checksum
    with pytest.raises(Exception, match="incorrect data check"):
        read(bytes(packed), "jsonl")


def test_a_file_stored_unpacked_under_a_gzip_source_is_read_as_it_is():
    # CloudTrail normally writes .json.gz; an unpacked copy must not fail the source.
    assert read(as_jsonl(RECORDS), "jsonl", "gzip") == read(as_jsonl(RECORDS), "jsonl", "none")
    packed = gzip.compress(as_jsonl(RECORDS))
    assert read(packed, "jsonl", "zstd") == read(packed, "jsonl", "gzip")


class CountingStream(io.BytesIO):
    """Remembers how many bytes have been read from it."""

    taken = 0

    def read(self, size=-1):
        data = io.BytesIO.read(self, size)
        self.taken += len(data)
        return data


@pytest.mark.parametrize("fmt", ["jsonl", "json_array", "json_concat", "cloudtrail", "csv", "text"])
def test_parsers_stream_instead_of_loading_the_object(fmt):
    rows = [{"n": number, "pad": "x" * 100} for number in range(20000)]
    if fmt == "jsonl":
        data = as_jsonl(rows)
    elif fmt == "json_array":
        data = json.dumps(rows).encode("utf-8")
    elif fmt == "json_concat":
        data = "".join(json.dumps(r) for r in rows).encode("utf-8")
    elif fmt == "cloudtrail":
        data = json.dumps({"Records": rows}).encode("utf-8")
    else:
        data = b"n,pad\n" + b"".join(b"%d,%s\n" % (r["n"], b"x" * 100) for r in rows)
    stream = CountingStream(data)
    records = read_records(stream, fmt, "none", chunk_bytes=4096)
    next(records)
    assert stream.taken <= 3 * 4096 < len(data) // 100
    assert sum(1 for _ in records) == (20000 if fmt != "text" else 20001) - 1


# -- JSON parsers ----------------------------------------------------------------------


@pytest.mark.parametrize("chunk", CHUNKS)
def test_jsonl(chunk):
    data = as_jsonl(RECORDS)
    assert read(data, "jsonl", chunk=chunk) == (RECORDS, 0, len(data))
    assert read(gzip.compress(data), "jsonl", chunk=chunk) == (RECORDS, 0, len(data))


def test_jsonl_counts_and_skips_bad_lines():
    data = (b'{"a": 1}\n'
            b'this is not json\n'
            b'\n'
            b'   \r\n'
            b'{"b": 2}\r\n'
            b'{"cut": \n'
            b'[1, 2, 3]\n'
            b'"just a string"\n'
            b'{"c": 3}')
    assert read(data, "jsonl") == ([{"a": 1}, {"b": 2}, {"c": 3}], 4, len(data))
    assert read(data, "jsonl", chunk=5)[:2] == ([{"a": 1}, {"b": 2}, {"c": 3}], 4)


def test_jsonl_keeps_events_with_invalid_utf8():
    records, bad, _ = read(b'{"a": "ok"}\n{"a": "bad \xff byte"}\n', "jsonl")
    assert bad == 0
    assert records == [{"a": "ok"}, {"a": "bad \ufffd byte"}]


def test_json_values_that_are_not_json_become_null_or_stay_text():
    data = b'{"a": NaN, "b": Infinity, "c": -Infinity, "d": "tab\there"}\n'
    records, bad, _ = read(data, "jsonl")
    assert bad == 0
    assert records == [{"a": None, "b": None, "c": None, "d": "tab\there"}]
    assert json.loads(json.dumps(records, allow_nan=False)) == records


@pytest.mark.parametrize("fmt, wrap", [
    ("jsonl", lambda rows: b"\n".join(rows) + b"\n"),
    ("json_concat", lambda rows: b"\n".join(rows) + b"\n"),
    ("json_array", lambda rows: b"[\n" + b",\n".join(rows) + b"\n]"),
    ("cloudtrail", lambda rows: b'{"Records": [\n' + b",\n".join(rows) + b"\n]}"),
], ids=["jsonl", "json_concat", "json_array", "cloudtrail"])
def test_a_number_too_large_for_a_float_becomes_null(fmt, wrap):
    # `1e999` is a JSON number by its grammar and reads as infinity. Kept, it would come
    # back in a search answer as the word Infinity, which no browser reads as JSON, and
    # it would turn the sum and the average of its field into NaN.
    rows = [b'{"n": 1, "size": 1e999, "low": -1e999, "list": [2E400, {"deep": -2e400}]}',
            b'{"n": 2, "size": 1e308, "low": -0.0, "whole": 123456789012345678901234567890}']
    records, bad, _ = read(wrap(rows), fmt)
    assert bad == 0
    assert records == [
        {"n": 1, "size": None, "low": None, "list": [None, {"deep": None}]},
        {"n": 2, "size": 1e308, "low": -0.0, "whole": 123456789012345678901234567890}]
    assert json.loads(json.dumps(records, allow_nan=False)) == records


# Nested deeper than the JSON decoder goes: it takes a hostile sender to write one.
DEEP = b'{"deep": ' + b"[" * 3000 + b"]" * 3000 + b"}"


@pytest.mark.parametrize("fmt", ["jsonl", "json_concat"])
@pytest.mark.parametrize("depth", [3000, 100000])
def test_a_record_nested_too_deep_is_one_bad_record_and_the_rest_is_read(fmt, depth):
    deep = b'{"deep": ' + b"[" * depth + b"]" * depth + b"}"
    data = b'{"a": 1}\n' + deep + b'\n{"b": 2}\n'
    assert read(data, fmt)[:2] == ([{"a": 1}, {"b": 2}], 1)
    assert read(data)[:2] == ([{"a": 1}, {"b": 2}], 1)             # the format is guessed


def test_a_too_deep_first_line_does_not_stop_the_format_being_guessed():
    data = DEEP + b'\n{"a": 1}\n{"b": 2}\n'
    assert detect_format(data) == "json_concat"
    assert read(data)[:2] == ([{"a": 1}, {"b": 2}], 1)


@pytest.mark.parametrize("fmt, data", [
    ("json_array", b'[\n{"a": 1},\n' + DEEP + b',\n{"b": 2}\n]'),
    ("cloudtrail", b'{"Records": [\n{"a": 1},\n' + DEEP + b',\n{"b": 2}\n]}'),
], ids=["json_array", "cloudtrail"])
def test_a_too_deep_element_is_skipped_and_reading_resumes_on_the_next_line(fmt, data):
    assert read(data, fmt)[:2] == ([{"a": 1}, {"b": 2}], 1)


def test_a_too_deep_line_is_handed_to_the_reject_hook_with_its_line_number():
    stats = ParseStats()
    told = []
    stats.on_reject = lambda code, text, line, offset, cut: told.append((code, line, text[:12]))
    data = b'{"a": 1}\n' + DEEP + b'\n{"b": 2}\n'
    assert list(read_records(io.BytesIO(data), "jsonl", stats=stats)) == [{"a": 1}, {"b": 2}]
    assert told == [("invalid_json", 2, '{"deep": [[[')]


@pytest.mark.parametrize("chunk", CHUNKS)
@pytest.mark.parametrize("indent", [None, 2])
def test_json_array(chunk, indent):
    data = json.dumps(RECORDS, ensure_ascii=False, indent=indent).encode("utf-8")
    assert read(data, "json_array", chunk=chunk) == (RECORDS, 0, len(data))


def test_json_array_edge_shapes():
    assert read(b"[]", "json_array")[:2] == ([], 0)
    assert read(b"", "json_array")[:2] == ([], 0)
    assert read(b' \n [ {"a": 1} , {"b": 2} ] \n', "json_array")[:2] == ([{"a": 1}, {"b": 2}], 0)
    assert read(b'\xef\xbb\xbf[{"a": 1}]', "json_array")[:2] == ([{"a": 1}], 0)
    # Values that are not objects are counted, including numbers cut by a chunk boundary.
    assert read(b'[1, 23, 456, {"a": 1}, "x"]', "json_array", chunk=2)[:2] == ([{"a": 1}], 4)
    # No opening bracket: read the objects that are there.
    assert read(b'{"a": 1} {"b": 2}', "json_array")[:2] == ([{"a": 1}, {"b": 2}], 0)


@pytest.mark.parametrize("chunk", CHUNKS)
def test_json_array_skips_a_bad_element_and_resumes_on_the_next_line(chunk):
    data = b'[{"a": 1},\n{"b": oops},\n{"c": 3},\n{"d": 4}]'
    assert read(data, "json_array", chunk=chunk)[:2] == ([{"a": 1}, {"c": 3}, {"d": 4}], 1)


@pytest.mark.parametrize("chunk", CHUNKS)
def test_json_array_cut_off_mid_element_keeps_what_came_before(chunk):
    data = b'[{"a": 1},{"b": 2},{"c": "unfinis'
    assert read(data, "json_array", chunk=chunk)[:2] == ([{"a": 1}, {"b": 2}], 1)


@pytest.mark.parametrize("chunk", CHUNKS)
def test_json_concat(chunk):
    packed = "".join(json.dumps(r, ensure_ascii=False) for r in RECORDS).encode("utf-8")
    pretty = "\n".join(json.dumps(r, ensure_ascii=False, indent=2) for r in RECORDS).encode("utf-8")
    assert read(packed, "json_concat", chunk=chunk) == (RECORDS, 0, len(packed))
    assert read(pretty, "json_concat", chunk=chunk) == (RECORDS, 0, len(pretty))


@pytest.mark.parametrize("chunk", CHUNKS)
def test_json_concat_skips_bad_lines(chunk):
    data = b'{"a": 1}\nnot json at all\n{"b": 2}\n{"broken": tru\n{"c": 3}\n42\n{"d": 4}'
    records, bad, _ = read(data, "json_concat", chunk=chunk)
    assert records == [{"a": 1}, {"b": 2}, {"c": 3}, {"d": 4}]
    assert bad == 3


def test_one_record_much_larger_than_the_chunk():
    big = {"blob": "x" * 200000, "items": list(range(5000))}
    for fmt, data in (("json_array", json.dumps([big, {"a": 1}])),
                      ("json_concat", json.dumps(big) + json.dumps({"a": 1})),
                      ("cloudtrail", json.dumps({"Records": [big, {"a": 1}]})),
                      ("jsonl", json.dumps(big) + "\n" + json.dumps({"a": 1}))):
        assert read(data.encode("utf-8"), fmt, chunk=1024)[:2] == ([big, {"a": 1}], 0), fmt


# -- CloudTrail ------------------------------------------------------------------------


@pytest.mark.parametrize("chunk", CHUNKS)
def test_cloudtrail_wrapper(chunk):
    data = json.dumps({"Records": RECORDS}, ensure_ascii=False).encode("utf-8")
    assert read(data, "cloudtrail", chunk=chunk) == (RECORDS, 0, len(data))
    assert read(gzip.compress(data), "cloudtrail", chunk=chunk) == (RECORDS, 0, len(data))


@pytest.mark.parametrize("chunk", CHUNKS)
def test_cloudtrail_pretty_printed_and_repeated_wrappers(chunk):
    pretty = json.dumps({"Records": RECORDS[:7]}, indent=4).encode("utf-8")
    assert read(pretty, "cloudtrail", chunk=chunk)[:2] == (RECORDS[:7], 0)
    one = json.dumps({"Records": RECORDS[:3]}).encode("utf-8")
    two = json.dumps({"Records": RECORDS[3:5]}).encode("utf-8")
    assert read(one + b"\n" + two + b"\n", "cloudtrail", chunk=chunk)[:2] == (RECORDS[:5], 0)
    assert read(one + two, "cloudtrail", chunk=chunk)[:2] == (RECORDS[:5], 0)


@pytest.mark.parametrize("chunk", CHUNKS)
def test_cloudtrail_events_that_are_not_wrapped(chunk):
    assert read(as_jsonl(RECORDS[:6]), "cloudtrail", chunk=chunk)[:2] == (RECORDS[:6], 0)
    # The wrapper is still recognised when "Records" is not the first key.
    data = json.dumps({"Source": "x", "Records": RECORDS[:4]}).encode("utf-8")
    assert read(data, "cloudtrail", chunk=chunk)[:2] == (RECORDS[:4], 0)


def test_cloudtrail_edge_shapes():
    assert read(b'{"Records": []}', "cloudtrail")[:2] == ([], 0)
    assert read(b"", "cloudtrail")[:2] == ([], 0)
    both = [{"a": 1}, {"b": 2}]
    assert read(b'{"Records": [{"a": 1}, 7, {"b": 2}]}', "cloudtrail")[:2] == (both, 1)
    # Cut off in the middle of the third record.
    assert read(b'{"Records": [{"a": 1},{"b": 2},{"c": ', "cloudtrail")[:2] == (both, 1)


# -- CSV, text, Parquet ----------------------------------------------------------------


@pytest.mark.parametrize("chunk", CHUNKS)
def test_csv_header_gives_keys_and_values_stay_strings(chunk):
    data = ('time,user,count,note\r\n'
            '2026-12-20T10:00:00Z,alice,3,plain\r\n'
            '2026-12-20T10:00:01Z,bob,007,"quoted, with comma"\r\n'
            '2026-12-20T10:00:02Z,carol,,"two\nlines ""here"""\r\n').encode("utf-8")
    records, bad, raw = read(data, "csv", chunk=chunk)
    assert bad == 0 and raw == len(data)
    assert records == [
        {"time": "2026-12-20T10:00:00Z", "user": "alice", "count": "3", "note": "plain"},
        {"time": "2026-12-20T10:00:01Z", "user": "bob", "count": "007",
         "note": "quoted, with comma"},
        {"time": "2026-12-20T10:00:02Z", "user": "carol", "count": "", "note": 'two\nlines "here"'},
    ]


def test_csv_odd_rows():
    data = (b'\xef\xbb\xbfa,b,,c\n'      # byte order mark, and a header cell with no name
            b'1,2,3,4\n'
            b'\n'                        # blank lines are ignored
            b'5,6\n'                     # short row: missing keys are left out
            b'7,8,9,10,11\n'             # long row: counted as bad
            b'12,13,14,15')
    records, bad, _ = read(data, "csv")
    assert records == [{"a": "1", "b": "2", "column_3": "3", "c": "4"},
                       {"a": "5", "b": "6"},
                       {"a": "12", "b": "13", "column_3": "14", "c": "15"}]
    assert bad == 1
    assert read(b"", "csv")[:2] == ([], 0)
    assert read(b"only,a,header\n", "csv")[:2] == ([], 0)


@pytest.mark.parametrize("chunk", CHUNKS)
def test_text_lines_become_messages(chunk):
    text = "first line\r\n\r\n  second line, caf\u00e9  \nthird\n\nlast without newline"
    data = text.encode("utf-8")
    records, bad, raw = read(data, "text", chunk=chunk)
    assert bad == 0 and raw == len(data)
    assert records == [{"message": "first line"}, {"message": "  second line, caf\u00e9  "},
                       {"message": "third"}, {"message": "last without newline"}]


def test_text_replaces_bytes_that_are_not_utf8():
    assert read(b"ok \xff\xfe bytes\n", "text")[0] == [{"message": "ok \ufffd\ufffd bytes"}]


def test_parquet_without_pyarrow_says_what_to_install():
    try:
        import pyarrow  # noqa: F401
    except ImportError:
        with pytest.raises(FormatError, match="pyarrow"):
            read(b"PAR1....PAR1", "parquet")
        with pytest.raises(FormatError, match="pyarrow"):
            read(b"PAR1....PAR1", "auto")
    else:
        pytest.skip("pyarrow is installed")


def test_parquet_rows_are_made_json_safe(monkeypatch):
    """Check the Parquet glue with a stand-in for pyarrow, which is not installed here."""
    rows = [{"when": datetime(2026, 12, 20, 10, 0, 1, 250000, tzinfo=timezone.utc),
             "day": date(2026, 12, 20), "amount": Decimal("12.5"), "blob": b"bytes\xff",
             "tags": ["a", {"b": 1}], "count": 3, "none": None}]

    class FakeBatch(object):
        def to_pylist(self):
            return rows

    class FakeParquetFile(object):
        def __init__(self, source):
            assert source.read() == b"PAR1 fake file content PAR1"

        def iter_batches(self):
            return [FakeBatch(), FakeBatch()]

    package = types.ModuleType("pyarrow")
    package.parquet = types.ModuleType("pyarrow.parquet")
    package.parquet.ParquetFile = FakeParquetFile
    monkeypatch.setitem(sys.modules, "pyarrow", package)
    monkeypatch.setitem(sys.modules, "pyarrow.parquet", package.parquet)

    expected = {"when": "2026-12-20T10:00:01.250000+00:00", "day": "2026-12-20", "amount": 12.5,
                "blob": "bytes\ufffd", "tags": ["a", {"b": 1}], "count": 3, "none": None}
    for fmt in ("parquet", "auto"):
        records, bad, raw = read(b"PAR1 fake file content PAR1", fmt)
        assert records == [expected, expected] and bad == 0 and raw == 27
        json.dumps(records)


# -- auto detection --------------------------------------------------------------------


@pytest.mark.parametrize("head,key,expected", [
    (b"PAR1\x15\x04", "data/part-0", "parquet"),
    (b"anything", "data/part-0.parquet", "parquet"),
    (b"a,b\n1,2\n", "exports/users.csv", "csv"),
    (b"a,b\n1,2\n", "exports/users.CSV.gz", "csv"),
    (b'[{"a": 1}]', "x.json", "json_array"),
    (b' \n[\n  {"a": 1}\n]', "x", "json_array"),
    (b"[]", "x", "json_array"),
    (b'{"Records":[{"a": 1}]}', "x.json.gz", "cloudtrail"),
    (b'{\n  "Records" : [\n', "x", "cloudtrail"),
    (b'{"a": 1}\n{"a": 2}\n', "x.log", "jsonl"),
    (b'\xef\xbb\xbf{"a": 1}\n', "x", "jsonl"),
    (b'{\n  "a": 1\n}\n{\n  "a": 2\n}', "x", "json_concat"),
    (b'{"a": 1}{"a": 2}', "x", "json_concat"),
    (b'{"a": 1}', "x", "json_concat"),
    (b"[2026-12-20 10:00:01] started\n", "app.log", "text"),
    (b"Dec 20 10:00:01 host sshd[1]: ok\n", "x", "text"),
    (b"", "x", "text"),
])
def test_detect_format(head, key, expected):
    assert detect_format(head, key) == expected


@pytest.mark.parametrize("chunk", [7, 1 << 20])
def test_auto_reads_each_shape_end_to_end(chunk):
    shapes = [
        as_jsonl(RECORDS),
        json.dumps(RECORDS).encode("utf-8"),
        json.dumps({"Records": RECORDS}).encode("utf-8"),
        "\n".join(json.dumps(r, indent=1) for r in RECORDS).encode("utf-8"),
    ]
    for data in shapes:
        assert read(data, chunk=chunk) == (RECORDS, 0, len(data))
        assert read(gzip.compress(data), chunk=chunk) == (RECORDS, 0, len(data))
    assert read(b"plain\ntext\n", key="app.log", chunk=chunk)[0] == [{"message": "plain"},
                                                                    {"message": "text"}]
    assert read(b"a,b\n1,2\n", key="t.csv", chunk=chunk)[0] == [{"a": "1", "b": "2"}]


def test_unknown_format_is_an_error():
    with pytest.raises(FormatError, match="unknown format"):
        read(b"{}", "xml")


def test_parse_records_takes_an_already_decompressed_stream():
    stats = ParseStats()
    assert list(parse_records(io.BytesIO(b'{"a": 1}\n'), "jsonl", stats=stats)) == [{"a": 1}]
    assert stats.raw_bytes == 9
    assert list(parse_records(io.BytesIO(b'{"a": 1}\n'))) == [{"a": 1}]


# -- source hooks: parse_line and unwrap -----------------------------------------------


def flow_line(line):
    """A line parser like a source type would supply: `start action user`, `#` comments."""
    if line.startswith("#") or line.startswith("start "):
        return None
    start, action, user = line.split()
    if action == "LIST":
        return [start, user]  # not a record
    return {"start": int(start), "action": action, "user": user}


def read_with(data, fmt="auto", chunk=1 << 20, key="", **hooks):
    """Parse bytes with source hooks; return `(records, bad record count)`."""
    stats = ParseStats()
    records = list(read_records(io.BytesIO(data), fmt, "auto", key, stats, chunk_bytes=chunk,
                                **hooks))
    return records, stats.bad_records


@pytest.mark.parametrize("chunk", CHUNKS)
@pytest.mark.parametrize("fmt", ["text", "auto"])
def test_parse_line_makes_the_record_of_each_text_line(fmt, chunk):
    data = (b"start action user\r\n"
            b"# a comment\n"
            b"1797768000 ACCEPT ana\n"
            b"\n"
            b"this line has too many words in it\n"
            b"1797768060 REJECT ben\r\n"
            b"1797768090 LIST cy\n"
            b"1797768120 ACCEPT dee")
    records, bad = read_with(data, fmt, chunk, parse_line=flow_line)
    assert records == [{"start": 1797768000, "action": "ACCEPT", "user": "ana"},
                       {"start": 1797768060, "action": "REJECT", "user": "ben"},
                       {"start": 1797768120, "action": "ACCEPT", "user": "dee"}]
    assert bad == 2  # the line it raised on and the line it returned a list for
    assert read_with(gzip.compress(data), fmt, chunk, parse_line=flow_line) == (records, 2)


def test_parse_line_may_skip_with_an_empty_dict_and_is_only_used_for_text():
    from collections import OrderedDict

    def parse(line):
        return OrderedDict(word=line) if line != "skip" else {}

    records, bad = read_with(b"one\nskip\ntwo\n", "text", parse_line=parse)
    assert (records, bad) == ([{"word": "one"}, {"word": "two"}], 0)
    assert all(type(record) is dict for record in records)
    assert read_with(b'{"a": 1}\n', "jsonl", parse_line=parse) == ([{"a": 1}], 0)
    assert read_with(b"a,b\n1,2\n", "csv", parse_line=parse) == ([{"a": "1", "b": "2"}], 0)
    assert read_with(b'{"a": 1}\n{"a": 2}\n', "auto", parse_line=parse)[0] == [{"a": 1}, {"a": 2}]


KEYS = ("records", "Records")


def wrapper_shapes():
    one, two, three = RECORDS[:4], RECORDS[4:9], RECORDS[9:10]
    plain = RECORDS[10]

    def wrap(records, key="records", **more):
        return json.dumps(dict({key: records}, **more), ensure_ascii=False)

    return [
        # (format, text, expected records)
        ("jsonl", wrap(one) + "\n" + json.dumps(plain) + "\n" + wrap(two, "Records") + "\n",
         one + [plain] + two),
        ("json_concat", wrap(one), one),
        ("json_concat", json.dumps({"records": one}, indent=2), one),
        ("json_concat", wrap(one) + wrap(two, "Records") + "\n" + json.dumps(plain) + wrap(three),
         one + two + [plain] + three),
        # Other members after the array, or before it.
        ("json_concat", wrap(one, count=4, next=None) + wrap(two, nested={"records": [1]})
         + wrap(three), one + two + three),
        ("json_concat", json.dumps({"count": 4, "records": one}) + wrap(two), one + two),
        ("json_array", "[" + wrap(one) + "," + json.dumps(plain) + "," + wrap(two) + "]",
         one + [plain] + two),
        ("cloudtrail", wrap(one, "Records") + wrap(two, "records"), one + two),
        ("auto", wrap(one) + "\n", one),
        ("auto", json.dumps({"records": one + two}, indent=1), one + two),
    ]


@pytest.mark.parametrize("chunk", CHUNKS)
@pytest.mark.parametrize("shape", range(len(wrapper_shapes())))
def test_unwrap_emits_the_elements_of_wrapper_arrays(shape, chunk):
    fmt, text, expected = wrapper_shapes()[shape]
    data = text.encode("utf-8")
    assert read_with(data, fmt, chunk, unwrap=KEYS) == (expected, 0)
    assert read_with(gzip.compress(data), fmt, chunk, unwrap=KEYS) == (expected, 0)


@pytest.mark.parametrize("fmt", ["jsonl", "json_concat", "json_array", "cloudtrail"])
def test_unwrap_needs_exactly_one_of_the_keys_to_hold_an_array(fmt):
    both = {"records": [{"a": 1}], "Records": [{"b": 2}], "note": "two arrays"}
    none = {"records": "not an array", "Records": {"a": 1}}
    other = {"items": [{"a": 1}]}
    values = [{"first": True}, both, none, other]
    text = "\n".join(json.dumps(value) for value in values)
    if fmt == "json_array":
        text = "[" + text.replace("\n", ",") + "]"
    keys = ("records", "Records") if fmt != "cloudtrail" else ("records",)
    assert read_with(text.encode(), fmt, unwrap=keys) == (values, 0)
    # Without the hook nothing is unwrapped (CloudTrail's own `Records` aside).
    wrapped = json.dumps({"records": [{"a": 1}]}).encode()
    assert read_with(wrapped, fmt) == ([{"records": [{"a": 1}]}], 0)


def test_unwrap_counts_elements_that_are_not_objects_and_survives_damage():
    data = b'{"records": [{"a": 1}, 7, "text", {"b": 2}]}\n{"records": [3]}\n'
    for fmt in ("jsonl", "json_concat", "json_array"):
        assert read_with(data, fmt, unwrap=("records",)) == ([{"a": 1}, {"b": 2}], 3)
    # Malformed members after the array cost one bad record; the next line is read.
    data = b'{"records": [{"a": 1}], "count": oops}\n{"records": [{"b": 2}]}\n{"c": 3}\n'
    assert read_with(data, "json_concat", unwrap=("records",)) == (
        [{"a": 1}, {"b": 2}, {"c": 3}], 1)
    # Cut off inside the array, and inside the members after it.
    assert read_with(b'{"records": [{"a": 1}, {"b": ', "json_concat", unwrap=("records",)) == (
        [{"a": 1}], 1)
    assert read_with(b'{"records": [{"a": 1}], "count": ', "json_concat",
                     unwrap=("records",)) == ([{"a": 1}], 1)
    assert read_with(b'{"records": []}', "json_concat", unwrap=("records",)) == ([], 0)


def test_unwrap_accepts_one_key_as_a_string_and_ignores_other_formats():
    data = b'{"records": [{"a": 1}]}\n'
    assert read_with(data, "jsonl", unwrap="records") == ([{"a": 1}], 0)
    assert read_with(b"records\nx\n", "csv", unwrap=("records",)) == ([{"records": "x"}], 0)
    assert read_with(b"records\n", "text", unwrap=("records",)) == ([{"message": "records"}], 0)


@pytest.mark.parametrize("lead", ['{"records": [', '{"count": 20000, "records": ['])
def test_a_wrapper_that_opens_with_its_array_is_streamed(lead):
    rows = [{"n": number, "pad": "x" * 100} for number in range(20000)]
    data = (lead + ",".join(json.dumps(row) for row in rows) + '], "more": 1}').encode()
    stream = CountingStream(data)
    records = read_records(stream, "json_concat", "none", chunk_bytes=4096, unwrap=("records",))
    assert next(records) == rows[0]
    streamed = lead.startswith('{"records"')
    # Only a wrapper that starts with its array can be read before its end is known.
    assert (stream.taken <= 3 * 4096) == streamed
    assert sum(1 for _ in records) == 19999


def test_cloudtrail_events_in_one_top_level_array_are_read():
    # An export or a console download: `[{...}, {...}]` instead of `{"Records": [...]}`.
    events = [{"eventName": "GetCallerIdentity", "n": 1}, {"eventName": "ListBuckets", "n": 2}]
    pretty = json.dumps(events, indent=3).encode("utf-8")
    stats = ParseStats()
    assert list(read_records(io.BytesIO(pretty), "cloudtrail", "none", stats=stats)) == events
    assert stats.bad_records == 0
    wrapped = json.dumps([{"Records": events}, {"Records": events[:1]}]).encode("utf-8")
    assert list(read_records(io.BytesIO(wrapped), "cloudtrail", "none")) == events + events[:1]
    assert list(read_records(io.BytesIO(b"  [ ]  "), "cloudtrail", "none")) == []
