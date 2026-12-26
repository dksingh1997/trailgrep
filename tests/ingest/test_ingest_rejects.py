"""Records a format reader refuses: told to `ParseStats.on_reject` with where they sit,
kept on `ObjectStats` and `ObjectResult` up to a limit, with their text masked."""

import io
import json
import os

import pytest

from trailgrep.ingest import DONE, FAILED, IngestRunner, MemoryFileState
from trailgrep.ingest import formats
from trailgrep.ingest.formats import ParseStats
from trailgrep.ingest.pipeline import IndexRule, ObjectStats, compile_rule, process_object
from trailgrep.ingest.runner import SqliteFileState, ingest_object
from trailgrep.ingest.transforms import (REJECT_MASK_CHARS, REJECT_TAIL_CHARS, REJECT_TEXT_BYTES,
                                      TextMask)
from trailgrep.objstore import LocalStore
from test_ingest_support import FileEngine, RecordingEngine, put_object, use_stub_source

EMAIL = [{"type": "redact", "patterns": ["email"]}]


def refused_by(parse, data, **options):
    """`(records, [what on_reject was told], bad_records)` for one parser."""
    stats = ParseStats()
    told = []
    stats.on_reject = lambda *args: told.append(args)
    records = list(parse(io.BytesIO(data), stats, **options))
    return records, told, stats.bad_records


def rule(**fields):
    values = dict(id="r1", name="App", index="app", source_type="test:rejects", prefix="app/",
                  format="jsonl", compression="none",
                  steps=[{"type": "extract_timestamp", "fields": ["time"]}])
    values.update(fields)
    return IndexRule(**values)


def line(number):
    return json.dumps({"time": "2026-12-20T10:00:%02dZ" % (number % 60), "n": number})


# -- the format readers ----------------------------------------------------------------


@pytest.mark.parametrize("chunk_bytes", [8, 64, 1 << 20])
def test_json_lines_say_which_line_was_refused(chunk_bytes):
    data = ('{"n": 1}\n{"n": 2\n\n{"n": 3}\n[4]\r\n"five"\n{"n": 6}\n   \nnot json'
            ).encode("utf-8")
    records, told, bad = refused_by(formats.parse_jsonl, data, chunk_bytes=chunk_bytes)
    assert [record["n"] for record in records] == [1, 3, 6]
    assert bad == 4
    # (code, text, line, offset, whether the text is only the start of the record)
    assert told == [("invalid_json", '{"n": 2', 2, None, False),
                    ("not_an_object", "[4]\r", 5, None, False),
                    ("not_an_object", '"five"', 6, None, False),
                    ("invalid_json", "not json", 9, None, False)]


def test_without_a_hook_a_refused_record_is_only_counted():
    data = b'{"n": 1}\nnope\n[2]\n{"n": 3}\n'
    stats = ParseStats()
    assert stats.on_reject is None
    assert [record["n"] for record in formats.parse_jsonl(io.BytesIO(data), stats)] == [1, 3]
    assert stats.bad_records == 2


def test_csv_rows_say_which_line_was_refused():
    data = b"a,b\n1,2\n3,4,5\n6,7\n\"8\n8\",9,10\n"
    records, told, bad = refused_by(formats.parse_csv, data)
    assert records == [{"a": "1", "b": "2"}, {"a": "6", "b": "7"}] and bad == 2
    assert told == [("csv_extra_cells", "3,4,5", 3, None, False),
                    ("csv_extra_cells", '"8\n8",9,10', 6, None, False)]   # where the row ends
    # A row the CSV reader itself cannot read: a cell beyond its size limit.
    huge = b"a,b\n1,2\n" + b"x" * 200000 + b",3\n4,5\n"
    records, told, bad = refused_by(formats.parse_csv, huge)
    assert records == [{"a": "1", "b": "2"}, {"a": "4", "b": "5"}] and bad == 1
    code, text, row, offset, cut = told[0]
    assert (code, row, offset) == ("csv_error", 3, None) and text.startswith("xxxx")


def test_json_values_that_are_not_objects_are_written_as_text_again():
    data = json.dumps([{"n": 1}, 7, "text", [1, {"a": None}], {"n": 2}]).encode("utf-8")
    records, told, bad = refused_by(formats.parse_json_array, data)
    assert [record["n"] for record in records] == [1, 2] and bad == 3
    assert told == [("not_an_object", "7", None, None, False),
                    ("not_an_object", '"text"', None, None, False),
                    ("not_an_object", '[1,{"a":null}]', None, None, False)]
    wrapped = json.dumps({"Records": [{"n": 1}, "odd", {"n": 2}]}).encode("utf-8")
    records, told, bad = refused_by(formats.parse_cloudtrail, wrapped, chunk_bytes=16)
    assert [record["n"] for record in records] == [1, 2]
    assert told == [("not_an_object", '"odd"', None, None, False)]
    # A value far larger than what is kept is cut while it is written, not afterwards.
    big = json.dumps([["y" * 1000] * 200]).encode("utf-8")
    _records, told, _bad = refused_by(formats.parse_json_array, big)
    code, text, _line, _offset, cut = told[0]
    assert code == "not_an_object" and cut is True
    assert len(text) == formats.REJECT_TEXT_CHARS and text.startswith('["yyy')


@pytest.mark.parametrize("chunk_bytes", [4, 16, 1 << 20])
def test_text_between_json_values_is_refused_with_its_place_in_the_file(chunk_bytes):
    # The reader skips from the text it cannot read to the end of that line.
    data = b'{"n": 1} oops {"n": 2}\n{"n": 3} {"n": 4}'
    records, told, bad = refused_by(formats.parse_json_concat, data, chunk_bytes=chunk_bytes)
    assert [record["n"] for record in records] == [1, 3, 4] and bad == 1
    code, text, row, offset, _cut = told[0]
    assert (code, row, offset) == ("invalid_json", None, 9)
    assert data.decode("utf-8")[offset:].startswith(text) and text.startswith("oops")


def test_lines_the_source_parser_refuses_keep_their_line_number():
    def parse(text):
        if text.startswith("#"):
            return None                       # a comment: skipped, not refused
        if text == "boom":
            raise ValueError("cannot read %r" % (text,))
        if text == "list":
            return [text]
        return {"message": text}

    data = b"# header\none\nboom\r\n\ntwo\nlist\n"
    for chunk_bytes in (4, 1 << 20):
        records, told, bad = refused_by(formats.parse_text, data, chunk_bytes=chunk_bytes,
                                        parse_line=parse)
        assert [record["message"] for record in records] == ["one", "two"] and bad == 2
        assert told == [("line_not_parsed", "boom", 3, None, False),
                        ("line_not_parsed", "list", 6, None, False)]


# -- masking text that has no fields ---------------------------------------------------


def test_a_rule_without_privacy_steps_keeps_the_text_as_it_is():
    mask = TextMask([{"type": "normalize"}, {"type": "drop_fields", "fields": ["debug"]}])
    assert (mask.mode, mask.signature) == ("none", "")
    assert mask.keep("carol@example.com said hi") == ("carol@example.com said hi", "stored",
                                                      False)
    assert mask.keep(None) == (None, "none", False)
    assert TextMask().mode == "none" and TextMask(None).keep("x") == ("x", "stored", False)


def test_pattern_masks_run_over_the_whole_text_whatever_fields_they_name():
    mask = TextMask([{"type": "redact", "patterns": ["email"], "fields": ["user.email"],
                      "when": "level=debug"},
                     {"type": "redact", "pattern": r"token=(\w+)", "mode": "remove"}])
    assert mask.mode == "patterns" and len(mask.signature) == 16
    assert mask.keep('{"user": "carol@example.com", "q": "token=abc123"') == (
        '{"user": "[REDACTED]", "q": "token="', "masked", False)
    # The signature follows the privacy steps and nothing else.
    same = TextMask([{"type": "normalize"},
                     {"type": "redact", "patterns": ["email"], "fields": ["user.email"],
                      "when": "level=debug"},
                     {"type": "redact", "pattern": r"token=(\w+)", "mode": "remove"}])
    assert same.signature == mask.signature
    assert TextMask(EMAIL).signature != mask.signature


@pytest.mark.parametrize("steps", [
    [{"type": "redact", "fields": ["user"]}],
    [{"type": "hash", "fields": ["user"]}],
    EMAIL + [{"type": "hash", "fields": ["user"]}],
    [{"type": "redact", "pattern": "(unclosed"}],          # a mask that cannot be built
])
def test_a_rule_that_hides_whole_fields_keeps_nothing(steps):
    mask = TextMask(steps)
    assert mask.mode == "fields"
    assert mask.keep("carol@example.com said hi") == (None, "withheld", False)
    assert mask.keep(None) == (None, "none", False)


def test_the_kept_text_is_cut_to_4_kb_on_a_character_boundary():
    assert REJECT_TEXT_BYTES == 4096
    mask = TextMask()
    assert mask.keep("x" * 4096) == ("x" * 4096, "stored", False)
    assert mask.keep("x" * 4097) == ("x" * 4096, "stored", True)
    text, status, truncated = mask.keep("ab" + "\u20ac" * 2000)       # three bytes each
    assert truncated is True and text == "ab" + "\u20ac" * 1364
    assert len(text.encode("utf-8")) == 4094
    assert mask.keep("short", cut=True) == ("short", "stored", True)
    assert mask.keep("\ud83d broken surrogate")[0] == "? broken surrogate"


def test_a_masked_text_that_is_cut_loses_its_end():
    """The cut can go through a secret, which then does not match its pattern."""
    mask = TextMask(EMAIL)
    head = "a" * (REJECT_MASK_CHARS - 10)
    text, status, truncated = mask.keep(head + "carol@example.com and more")
    assert status == "masked" and truncated is True
    assert text == "a" * REJECT_TEXT_BYTES                 # "carol@exam" was in the dropped end
    # The same when the reader already cut the record.
    text, status, truncated = mask.keep("b" * 2000 + " dave@exa", cut=True)
    assert (text, status, truncated) == ("b" * (2009 - REJECT_TAIL_CHARS), "masked", True)
    # A whole record is masked to its end.
    assert mask.keep("b" * 2000 + " dave@example.com") == ("b" * 2000 + " [REDACTED]",
                                                           "masked", False)


# -- one object ------------------------------------------------------------------------


def test_object_stats_keep_the_first_records_and_count_the_rest(tmp_path, monkeypatch):
    use_stub_source(monkeypatch, id="test:rejects")
    lines = [line(0), "bad a", "[1]", line(3), "bad b", "bad c", "[2]"]
    info = put_object(tmp_path, "app/a.jsonl", ("\n".join(lines) + "\n").encode("utf-8"))
    store = LocalStore(str(tmp_path))

    stats = ObjectStats(max_rejects=3, mask=TextMask(EMAIL))
    events = list(process_object(store, info, rule(), stats=stats))
    assert [event["n"] for event in events] == [0, 3] and stats.bad_records == 5
    # (code, format, line, offset, text, text status, truncated)
    assert stats.rejects == [("invalid_json", "jsonl", 2, None, "bad a", "masked", False),
                             ("not_an_object", "jsonl", 3, None, "[1]", "masked", False),
                             ("invalid_json", "jsonl", 5, None, "bad b", "masked", False)]
    assert stats.more_rejects == {"invalid_json": 1, "not_an_object": 1}

    # The default keeps nothing and sets no hook: a refused record costs what it did.
    plain = ObjectStats()
    assert plain.on_reject is None
    assert len(list(process_object(store, info, rule(), stats=plain))) == 2
    assert (plain.bad_records, plain.rejects, plain.more_rejects) == (5, [], {})


def test_the_rule_masks_the_text_before_it_is_kept(tmp_path, monkeypatch):
    use_stub_source(monkeypatch, id="test:rejects")
    info = put_object(tmp_path, "app/a.jsonl",
                      (line(0) + '\n{"user": "carol@example.com"\n').encode("utf-8"))
    store = LocalStore(str(tmp_path))
    for steps, expected in (
            (EMAIL, ('{"user": "[REDACTED]"', "masked")),
            ([{"type": "redact", "fields": ["user"]}], (None, "withheld")),
            ([{"type": "drop_fields", "fields": ["user"]}], ('{"user": "carol@example.com"',
                                                             "stored"))):
        result = ingest_object(store, RecordingEngine(), rule(steps=steps), info,
                               max_rejects=10)
        assert result.status == DONE and result.bad_records == 1
        assert [(item[4], item[5]) for item in result.rejects] == [expected]
        assert compile_rule(rule(steps=steps)).text_mask.mode == {
            "masked": "patterns", "withheld": "fields", "stored": "none"}[expected[1]]


# -- the runner ------------------------------------------------------------------------


def fill(store, files=3, bad_every=4, per_file=12):
    for number in range(files):
        lines = ["bad %d-%d" % (number, item) if item % bad_every == 1 else line(item)
                 for item in range(per_file)]
        store.put("app/file-%d.jsonl" % number, ("\n".join(lines) + "\n").encode("utf-8"))


def test_the_runner_hands_refused_records_to_on_object(tmp_path, monkeypatch):
    use_stub_source(monkeypatch, id="test:rejects")
    store = LocalStore(str(tmp_path / "store"))
    fill(store)
    seen = []
    runner = IngestRunner(store, RecordingEngine(), [rule()], MemoryFileState(), max_rejects=2)
    runner.on_object = seen.append
    totals = runner.run_once()
    assert (totals.objects, totals.bad_records, totals.events) == (3, 9, 27)
    assert [result.key for result in seen] == ["app/file-%d.jsonl" % n for n in range(3)]
    for number, result in enumerate(seen):
        assert result.rejects == [
            ("invalid_json", "jsonl", 2, None, "bad %d-1" % number, "stored", False),
            ("invalid_json", "jsonl", 6, None, "bad %d-5" % number, "stored", False)]
        assert result.more_rejects == {"invalid_json": 1}
        assert (result.status, result.attempts) == (DONE, 0)

    # Without `max_rejects` the outcome carries none; `watch` gives the same as `run_once`.
    seen = []
    runner = IngestRunner(store, RecordingEngine(), [rule()], MemoryFileState())
    runner.on_object = seen.append
    runner.run_once()
    assert all(result.rejects == [] and result.more_rejects == {} and result.bad_records == 3
               for result in seen) and len(seen) == 3
    seen = []
    runner = IngestRunner(store, RecordingEngine(), [rule()], MemoryFileState(), max_rejects=1)
    runner.on_object = seen.append
    runner.watch(store.list("app/"))
    assert [len(result.rejects) for result in seen] == [1, 1, 1]
    assert all(result.more_rejects == {"invalid_json": 2} for result in seen)


def test_an_object_that_fails_says_which_attempt_it_was(tmp_path, monkeypatch):
    use_stub_source(monkeypatch, id="test:rejects")
    store = LocalStore(str(tmp_path / "store"))
    store.put("app/cut.jsonl.gz", b"\x1f\x8b\x08\x00 not really gzip")
    seen = []
    runner = IngestRunner(store, RecordingEngine(), [rule(compression="gzip")],
                          MemoryFileState(), max_rejects=5, max_attempts=3)
    runner.on_object = seen.append
    for _ in range(4):
        runner.run_once()
    assert [(result.status, result.attempts) for result in seen] == [
        (FAILED, 1), (FAILED, 2), (FAILED, 3)]            # the fourth run leaves it alone


def test_worker_processes_send_the_refused_records_back(tmp_path):
    """The rule names everything itself: a worker process does not know the throwaway
    source types of this test session."""
    store = LocalStore(str(tmp_path / "store"))
    fill(store, files=6, per_file=40)
    os.mkdir(str(tmp_path / "engine"))
    state = SqliteFileState(str(tmp_path / "state.db"))
    steps = [{"type": "extract_timestamp", "fields": ["time"]},
             {"type": "redact", "pattern": r"bad (\d+)"}]
    plan = rule(source_type="test:unregistered", steps=steps)
    seen = []
    runner = IngestRunner(store, FileEngine(tmp_path / "engine"), [], state, batch_events=20,
                          batch_bytes=1500, max_rejects=3)
    runner.on_object = seen.append
    totals = runner.backfill(plan, workers=2)
    assert (totals.objects, totals.bad_records, totals.failed) == (6, 60, 0)
    assert sorted(result.key for result in seen) == ["app/file-%d.jsonl" % n for n in range(6)]
    for result in seen:
        # Masked in the worker: the number after "bad" never reaches this process.
        assert [(item[0], item[2], item[4], item[5]) for item in result.rejects] == [
            ("invalid_json", 2, "bad [REDACTED]-1", "masked"),
            ("invalid_json", 6, "bad [REDACTED]-5", "masked"),
            ("invalid_json", 10, "bad [REDACTED]-9", "masked")]
        assert result.more_rejects == {"invalid_json": 7}
    state.close()
