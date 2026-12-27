"""The benchmark of the two chunk writers, on a small generated corpus."""

import json
import os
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
    said = []
    monkeypatch.setattr("builtins.print", lambda *words, **options: said.append(words[0]))
    assert chunk_writer.main([str(out), "--events", "900", "--batch", "300", "--rounds", "1",
                              "--scratch", str(tmp_path / "scratch")] + files) == 0
    record = json.loads(out.read_text(encoding="utf-8"))
    assert [row["file"] for row in record["rows"]] == [Path(path).name for path in files]
    assert len(said) == 4 * len(files)
    for row in record["rows"]:
        assert 0 < row["events"] <= 900 and row["event_bytes"] > 0 and row["chunk_bytes"] > 0
        assert row["same_answers"] and row["same_chunk_and_word_index_bytes"]
        python = row["python_writer"]
        assert python["chunks_written_by_the_library"] == python["chunks_left_to_python"] == 0
        for name in ("native_writer_one_thread", "native_writer_auto_threads"):
            assert row[name]["chunks_written_by_the_library"] >= 1
            assert row[name]["chunks_left_to_python"] == 0
            assert row[name]["ingest_seconds"] > 0 and row[name]["writer_seconds"] > 0
    assert record["runtime"]["zlib_library"] == native.zlib_version()
    # What the process had before is put back.
    assert os.environ[chunk_writer.THREADS] == "7" and native.WRITE_VARIABLE not in os.environ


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
