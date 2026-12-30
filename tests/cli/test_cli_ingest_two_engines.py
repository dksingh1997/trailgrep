"""`trailgrep ingest` for one folder and more than one engine.

What the command remembers about the files of a folder is true of one index. It is
kept for each index apart, under what the engine says the index is: a folder ingested
into two engines in turn (staging and production, or the old engine and the new one
around a move) is read once for each, and going back to an engine reads only what is
new to it. With one set of records for the last index only, every run that went back
stored every event of every file a second time.

The engines are the built-in engine in folders of their own.
"""

import json
import os

from cli_testlib import NOW, Cli

from trailgrep.engine.chunk.engine import ChunkEngine

THREE = ["203.0.113.10", "203.0.113.20", "203.0.113.30"]


def line(minute):
    return json.dumps({"timestamp": "2026-12-24T09:%02d:00Z" % minute, "msg": "sign-in",
                       "user": "alice@example.com", "src_ip": "203.0.113.%d" % minute})


def deployment(tmp_path):
    """A command line whose engine is the built-in engine in the folder `--engine-url`
    names, and a folder with one file of three invented sign-ins."""
    opened = {}

    def factory(url):
        if url not in opened:
            opened[url] = ChunkEngine(url, scan_workers=0)
        return opened[url]

    cli = Cli(tmp_path, engine_factory=factory)
    path = cli.write("logs/app.jsonl", "\n".join(line(minute) for minute in (10, 20, 30))
                     + "\n")
    os.utime(path, (NOW - 1800, NOW - 1800))
    return cli, str(tmp_path / "logs")


def ingest(cli, engine_url, folder):
    return cli.ok("--engine", "chunk", "--engine-url", engine_url, "ingest", folder,
                  "--source", "custom:json", "--index", "app-logs")


def stored(engine_url):
    found = ChunkEngine(engine_url, scan_workers=0).search(
        ["app-logs"], {"size": 100, "query": {"match_all": {}}})
    return sorted(hit["_source"]["src_ip"] for hit in found["hits"]["hits"])


def test_one_folder_ingested_into_two_engines_in_turn_stores_no_event_twice(tmp_path):
    """The second engine rightly gets every file, and is not told that an index "was
    deleted". The next run for the first engine reads nothing: no file is new to it."""
    cli, folder = deployment(tmp_path)
    first, second = str(tmp_path / "engine-a"), str(tmp_path / "engine-b")
    ingest(cli, first, folder)
    other = ingest(cli, second, folder)
    assert stored(first) == THREE and stored(second) == THREE
    assert "was deleted" not in other.out and "every file is ingested" in other.out

    again = ingest(cli, first, folder)                   # no new file
    assert stored(first) == THREE, (
        "engine a held each of the 3 events once; after a run for engine b and the "
        "next run for engine a it holds %d. The command said: %s"
        % (len(stored(first)), again.out.strip()))
    assert "were ingested before" in again.out
    assert "were ingested before" in ingest(cli, second, folder).out
    assert stored(second) == THREE


def test_each_engine_gets_a_file_that_arrived_in_between_once(tmp_path):
    cli, folder = deployment(tmp_path)
    first, second = str(tmp_path / "engine-a"), str(tmp_path / "engine-b")
    ingest(cli, first, folder)
    ingest(cli, second, folder)
    late = cli.write("logs/late.jsonl", line(40) + "\n")
    os.utime(late, (NOW - 900, NOW - 900))
    four = THREE + ["203.0.113.40"]

    for engine_url in (first, second, first, second):
        ingest(cli, engine_url, folder)
    assert stored(first) == four and stored(second) == four


def test_the_engine_the_files_went_into_keeps_each_event_once_after_a_move(tmp_path):
    """`trailgrep engine move`, a run for the new engine, and the way back to the old
    one ("go back if you must"): the old engine, whose index the files went into, is
    not given them again. (What the run for the copy itself reads is not this test's
    matter.)"""
    cli, folder = deployment(tmp_path)
    old, new = str(tmp_path / "old-engine"), str(tmp_path / "new-engine")
    ingest(cli, old, folder)
    moved = cli.ok("--engine", "chunk", "--engine-url", old, "engine", "move",
                   "--to", "chunk", "--to-url", new)
    assert "Every index verified" in moved.out and stored(new) == THREE
    ingest(cli, new, folder)

    back = ingest(cli, old, folder)
    assert stored(old) == THREE, back.out
    assert "were ingested before" in back.out


def test_a_second_run_on_the_same_engine_reads_nothing(tmp_path):
    cli, folder = deployment(tmp_path)
    engine_url = str(tmp_path / "engine")
    ingest(cli, engine_url, folder)
    again = ingest(cli, engine_url, folder)
    assert "were ingested before" in again.out and stored(engine_url) == THREE
