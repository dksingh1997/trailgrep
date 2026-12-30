"""`trailgrep ingest` after its index was deleted, or deleted and created again.

"Files that were ingested before are skipped, so the command can be run again." What
"ingested before" means is kept in the data directory, one record for each file. Those
records are true of the index the files went into. When that index is gone, the files
are not in the one of the same name that takes its place: the command ingests them
again and says so, instead of ingesting nothing and ending with status 0.
"""

import json
import os
import sqlite3

from cli_testlib import NOW, Cli

from trailgrep.engine.chunk.engine import ChunkEngine

INGEST = ("--source", "custom:json", "--index", "app-logs", "--json")


def app_logs(cli, name="logs/app.jsonl", minutes=(10, 20, 30)):
    """A folder with one file of invented sign-in events, as JSON lines."""
    lines = [json.dumps({"timestamp": "2026-12-24T09:%02d:00Z" % minute, "msg": "sign-in",
                         "user": "alice@example.com", "src_ip": "203.0.113.%d" % minute})
             for minute in minutes]
    path = cli.write(name, "\n".join(lines) + "\n")
    os.utime(path, (NOW - 1800, NOW - 1800))
    return str(cli.root / "logs")


def ingest(cli, folder, *more):
    return cli.ok("ingest", folder, *(INGEST + more)).json()


def addresses(cli):
    return sorted(event["src_ip"] for event in cli.engine.events("app-logs"))


def forget_the_binding(cli):
    """Leave the data directory as a release before this one left it: the records of
    the files, and no record of which index they are for."""
    with sqlite3.connect(os.path.join(cli.data_dir, "ingest.db")) as db:
        removed = db.execute("DELETE FROM ingest_files WHERE key = ''").rowcount
    assert removed == 1


THREE = ["203.0.113.10", "203.0.113.20", "203.0.113.30"]


def test_ingest_after_the_index_was_deleted_fills_the_new_index(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    first = ingest(cli, folder)
    assert (first["index_created"], first["objects"], first["events"]) == (True, 1, 3)
    assert "index_replaced" not in first
    cli.ok("index", "delete", "app-logs", "--yes")
    assert not cli.engine.index_exists("app-logs")

    second = ingest(cli, folder)
    assert (second["index_created"], second["objects"], second["events"]) == (True, 1, 3)
    assert second["index_replaced"] is True
    assert addresses(cli) == THREE                       # all of them, in the new index

    third = ingest(cli, folder)                          # and once: the new index is known
    assert (third["index_created"], third["objects"], third["events"]) == (False, 0, 0)
    assert "index_replaced" not in third and addresses(cli) == THREE


def test_ingest_says_in_words_that_the_files_are_ingested_again(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    cli.ok("ingest", folder, "--source", "custom:json", "--index", "app-logs")
    cli.ok("index", "delete", "app-logs", "--yes")
    again = cli.ok("ingest", folder, "--source", "custom:json", "--index", "app-logs")
    lines = again.out.splitlines()
    assert lines[0] == "Created the index app-logs."
    assert lines[1].startswith("The index app-logs is not the one these files were ingested "
                               "into before") and "every file is ingested again" in lines[1]
    assert lines[2].startswith("Ingested 1 file, 3 events (")
    assert "were ingested before" not in again.out


def test_an_index_somebody_else_created_again_is_not_taken_for_the_one_before(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    ingest(cli, folder)
    cli.engine.delete_index("app-logs")
    cli.engine.create_index("app-logs")                  # the name is back, the events not
    second = ingest(cli, folder)
    assert (second["index_created"], second["index_replaced"]) == (False, True)
    assert (second["objects"], second["events"]) == (1, 3) and addresses(cli) == THREE
    app_logs(cli, "logs/more.jsonl", minutes=(40,))
    third = ingest(cli, folder)                          # only what is new, from then on
    assert (third["objects"], third["events"]) == (1, 1) and "index_replaced" not in third
    assert len(addresses(cli)) == 4


def test_two_deletions_in_a_row_and_a_file_that_arrived_in_between(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    ingest(cli, folder)
    for minute in (40, 50):
        cli.engine.delete_index("app-logs")
        app_logs(cli, "logs/more-%d.jsonl" % minute, minutes=(minute,))
        again = ingest(cli, folder)
        assert again["index_replaced"] is True
    assert addresses(cli) == THREE + ["203.0.113.40", "203.0.113.50"]


def test_records_of_a_release_before_are_kept_for_an_index_that_is_still_there(tmp_path):
    cli = Cli(tmp_path)
    cli.engine.create_index("app-logs")
    folder = app_logs(cli)
    first = ingest(cli, folder)
    assert (first["index_created"], first["events"]) == (False, 3)
    forget_the_binding(cli)

    again = ingest(cli, folder)                          # nothing is ingested twice
    assert (again["objects"], again["events"]) == (0, 0) and "index_replaced" not in again
    assert addresses(cli) == THREE
    cli.ok("index", "delete", "app-logs", "--yes")       # and from here on it is known
    after = ingest(cli, folder)
    assert after["index_replaced"] is True and addresses(cli) == THREE


def test_records_of_a_release_before_do_not_count_for_an_index_this_run_creates(tmp_path):
    cli = Cli(tmp_path)
    cli.engine.create_index("app-logs")
    folder = app_logs(cli)
    ingest(cli, folder)
    forget_the_binding(cli)
    cli.engine.delete_index("app-logs")

    again = ingest(cli, folder)
    assert (again["index_created"], again["objects"], again["events"]) == (True, 1, 3)
    assert addresses(cli) == THREE


def test_watch_ingests_again_into_an_index_that_was_created_again_meanwhile(tmp_path):
    naps = []

    def nap(seconds):
        naps.append(seconds)
        if len(naps) == 1:
            cli.engine.delete_index("app-logs")
            cli.engine.create_index("app-logs")
        else:
            raise KeyboardInterrupt()

    cli = Cli(tmp_path, sleep=nap)
    folder = app_logs(cli)
    result = cli.ok("ingest", folder, "--watch", "--interval", "2", *INGEST)
    assert len(naps) == 2
    assert result.json()["index_replaced"] is True and result.json()["events"] == 6
    assert "created again while this command was running" in result.err
    assert addresses(cli) == THREE


def test_watch_stops_and_says_so_when_its_index_is_deleted(tmp_path):
    naps = []

    def nap(seconds):
        naps.append(seconds)
        if len(naps) > 3:
            raise KeyboardInterrupt()                    # a watch that never noticed
        cli.engine.delete_index("app-logs")

    cli = Cli(tmp_path, sleep=nap)
    folder = app_logs(cli)
    result = cli.run("ingest", folder, "--watch", "--interval", "2", *INGEST)
    assert result.code == 1 and len(naps) == 1
    assert "was deleted while this command was running" in result.err
    assert not cli.engine.index_exists("app-logs")       # it is not made again in passing


def test_the_same_with_the_chunk_engine(tmp_path):
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
    cli = Cli(tmp_path, engine_factory=lambda url: engine)
    folder = app_logs(cli)

    def stored():
        found = engine.search(["app-logs"], {"size": 100, "query": {"match_all": {}}})
        return sorted(hit["_source"]["src_ip"] for hit in found["hits"]["hits"])

    assert ingest(cli, folder)["events"] == 3 and stored() == THREE
    assert ingest(cli, folder)["events"] == 0
    engine.delete_index("app-logs")
    again = ingest(cli, folder)
    assert (again["index_created"], again["index_replaced"], again["events"]) == (
        True, True, 3)
    assert stored() == THREE
    assert ingest(cli, folder)["events"] == 0 and stored() == THREE
