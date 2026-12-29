"""The benchmark of the two chunk writers, on a small generated corpus."""

import json
import os
import zlib
from pathlib import Path

import pytest

from bench.harness import chunk_tradeoffs, chunk_writer
from trailgrep.engine.chunk import native


@pytest.fixture
def files(dataset, tmp_path):
    prepared = tmp_path / "prepared"
    chunk_tradeoffs.prepare(Path(dataset["root"]), prepared)
    return sorted(str(path) for path in prepared.glob("*.jsonl"))


def test_without_the_native_writer_it_says_so(files, monkeypatch):
    monkeypatch.setenv(native.WRITE_VARIABLE, "off")
    with pytest.raises(RuntimeError, match="native/build.sh"):
        chunk_writer.compare(files[:1], most=50, batch=25, rounds=1)


def test_each_writer_gives_the_same_index(files, tmp_path, monkeypatch):
    for name in (native.MODE_VARIABLE, native.WRITE_VARIABLE, chunk_writer.THREADS):
        monkeypatch.delenv(name, raising=False)
    if not native.writes():
        pytest.skip("the native chunk writer is not built (run native/build.sh)")
    monkeypatch.setenv(chunk_writer.THREADS, "7")
    out = tmp_path / "out.json"
    # A folder that is in use: an index of someone else's, under the very name the
    # harness once gave its own and removed before every turn.
    scratch = tmp_path / "scratch"
    (scratch / "index").mkdir(parents=True)
    (scratch / "index" / "keep").write_text("not the harness's", encoding="utf-8")
    (scratch / "notes.txt").write_text("nor this", encoding="utf-8")
    said = []
    monkeypatch.setattr("builtins.print", lambda *words, **options: said.append(words[0]))
    assert chunk_writer.main([str(out), "--events", "900", "--batch", "300", "--rounds", "1",
                              "--scratch", str(scratch)] + files) == 0
    assert sorted(path.name for path in scratch.iterdir()) == ["index", "notes.txt"]
    assert (scratch / "index" / "keep").read_text(encoding="utf-8") == "not the harness's"
    record = json.loads(out.read_text(encoding="utf-8"))
    assert [row["file"] for row in record["rows"]] == [Path(path).name for path in files]
    assert len(said) == 4 * len(files)
    for row in record["rows"]:
        assert 0 < row["events"] <= 900 and row["event_bytes"] > 0 and row["chunk_bytes"] > 0
        assert row["same_answers"] and row["same_stored_events"] and row["same_word_index_size"]
        assert row["same_chunk_bytes"] is True and len(row["chunks_sha256"]) == 64
        assert row["chunks"] == -(-row["events"] // 300)
        python = row["python_writer"]
        assert python["chunks_written_by_the_library"] == python["chunks_left_to_python"] == 0
        # The text of the rows is taken only where the library writes, and is counted
        # into what that writer takes.
        assert python["row_text_seconds"] == 0
        # Nor does the library make any key of the word index where Python writes.
        assert python["key_seconds"] == 0 and python["chunks_with_keys_from_the_library"] == 0
        for name in ("native_writer_one_thread", "native_writer_auto_threads"):
            assert row[name]["chunks_written_by_the_library"] == row["chunks"]
            assert row[name]["chunks_left_to_python"] == 0
            if native.can_hash_ascii():
                assert row[name]["chunks_with_keys_from_the_library"] == row["chunks"]
                assert 0 < row[name]["key_seconds"] < row[name]["ingest_seconds"]
            assert row[name]["ingest_seconds"] > 0 and row[name]["writer_seconds"] > 0
            assert 0 <= row[name]["row_text_seconds"] <= row[name]["writer_seconds"]
            assert row[name]["writer_seconds"] <= row[name]["ingest_seconds"]
            assert set(row[name]) == set(chunk_writer.TIMES)
    assert record["runtime"]["zlib_library"] == native.zlib_version()
    # What the process had before is put back.
    assert os.environ[chunk_writer.THREADS] == "7" and native.WRITE_VARIABLE not in os.environ


def test_a_folder_that_is_not_there_is_made_and_left_empty(files, tmp_path, monkeypatch):
    for name in (native.MODE_VARIABLE, native.WRITE_VARIABLE, chunk_writer.THREADS):
        monkeypatch.delenv(name, raising=False)
    if not native.writes():
        pytest.skip("the native chunk writer is not built (run native/build.sh)")
    scratch = tmp_path / "new" / "scratch"
    chunk_writer.compare(files[:1], most=60, batch=30, rounds=1, scratch=str(scratch))
    assert scratch.is_dir() and list(scratch.iterdir()) == []
    # A run that stops leaves nothing behind either.
    monkeypatch.setattr(chunk_writer, "answers", lambda engine, events: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        chunk_writer.compare(files[:1], most=60, batch=30, rounds=1, scratch=str(scratch))
    assert list(scratch.iterdir()) == []


def test_a_turn_in_which_the_library_wrote_nothing_stops_the_run(files, tmp_path, monkeypatch):
    """From the review: with every chunk handed back by the library, the run went
    through and recorded the Python writer's time as the native writer's."""
    for name in (native.MODE_VARIABLE, native.WRITE_VARIABLE, chunk_writer.THREADS):
        monkeypatch.delenv(name, raising=False)
    if not native.writes():
        pytest.skip("the native chunk writer is not built (run native/build.sh)")
    library = native._library()
    inner = library.call
    declined = []

    def call(function, *arguments):
        if function is library.encode and (not declined or declined[0] != "one"):
            return 2, b"declined for this test"
        if function is library.encode:
            declined.append("more")
            if len(declined) == 3:
                return 2, b"declined for this test"
        return inner(function, *arguments)

    monkeypatch.setattr(library, "call", call)
    with pytest.raises(RuntimeError, match="wrote 0 of the 2 chunks .* left 2 to the Python"):
        chunk_writer.compare(files[:1], most=120, batch=60, rounds=1,
                             scratch=str(tmp_path / "scratch"))
    # One chunk of several is enough.
    declined.append("one")
    with pytest.raises(RuntimeError, match="wrote 1 of the 2 chunks .* left 1 to the Python"):
        chunk_writer.compare(files[:1], most=120, batch=60, rounds=1,
                             scratch=str(tmp_path / "scratch"))


def test_chunks_of_other_bytes_stop_the_run_where_zlib_is_the_same(files, tmp_path, monkeypatch):
    """The chunks are compared by what they are, not by how much they weigh. With one
    zlib on both sides other bytes stop the run; with two they are recorded."""
    for name in (native.MODE_VARIABLE, native.WRITE_VARIABLE, chunk_writer.THREADS):
        monkeypatch.delenv(name, raising=False)
    if not native.writes():
        pytest.skip("the native chunk writer is not built (run native/build.sh)")
    inner = chunk_writer.ingest_once

    def ingest_once(events, home, settings, wanted, batch):
        got = inner(events, home, settings, wanted, batch)
        if wanted == "native":
            # The same sizes and the same events, as a chunk compressed otherwise has.
            got["chunks"] = [digest[::-1] for digest in got["chunks"]]
        return got

    monkeypatch.setattr(chunk_writer, "ingest_once", ingest_once)
    monkeypatch.setattr(native, "zlib_version", lambda: zlib.ZLIB_RUNTIME_VERSION)
    with pytest.raises(RuntimeError, match="the bytes of the chunks differ"):
        chunk_writer.compare(files[:1], most=120, batch=60, rounds=1)
    monkeypatch.setattr(native, "zlib_version", lambda: "another one")
    record = chunk_writer.compare(files[:1], most=120, batch=60, rounds=1)
    assert [row["same_chunk_bytes"] for row in record["rows"]] == [False]
    assert record["rows"][0]["same_stored_events"] is True


def test_events_that_come_back_differently_stop_the_run(files, tmp_path, monkeypatch):
    for name in (native.MODE_VARIABLE, native.WRITE_VARIABLE, chunk_writer.THREADS):
        monkeypatch.delenv(name, raising=False)
    if not native.writes():
        pytest.skip("the native chunk writer is not built (run native/build.sh)")
    inner = chunk_writer.ingest_once

    def ingest_once(events, home, settings, wanted, batch):
        got = inner(events, home, settings, wanted, batch)
        if wanted == "native":
            got["stored_events"] = "another digest"
        return got

    monkeypatch.setattr(chunk_writer, "ingest_once", ingest_once)
    with pytest.raises(RuntimeError, match="stored_events differs between the writers"):
        chunk_writer.compare(files[:1], most=120, batch=60, rounds=1)


def test_an_index_that_answers_differently_stops_the_run(files, tmp_path, monkeypatch):
    for name in (native.MODE_VARIABLE, native.WRITE_VARIABLE, chunk_writer.THREADS):
        monkeypatch.delenv(name, raising=False)
    if not native.writes():
        pytest.skip("the native chunk writer is not built (run native/build.sh)")
    turns = []
    inner = chunk_writer.answers

    def answers(engine, events):
        turns.append(engine.writer)
        return inner(engine, events) + ([] if len(turns) < 2 else ["another answer"])

    monkeypatch.setattr(chunk_writer, "answers", answers)
    with pytest.raises(RuntimeError, match="answers differs between the writers"):
        chunk_writer.compare(files[:1], most=200, batch=100, rounds=1,
                             scratch=str(tmp_path / "scratch"))
    assert turns == ["python", "native"]
