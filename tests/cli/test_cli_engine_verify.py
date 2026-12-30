"""`trailgrep engine verify` and `trailgrep engine repair` say what they did not check.

`engine verify` without `--index` verifies every index the engine lists, and an
index is listed by its settings (`index.json`). A copy that holds the segments and
the commit record of an index and not its settings lists no such index: the command
printed "No indexes to verify." or a table of the other indexes, and exited 0, while
no event of that index could be searched. It now names what is stored under the
name of an index without settings, as an index that did not verify.

`engine repair --without-record` took in segments of new events that no receipt
stands for and reported none; it lists them now. And a segment that is stored again
after a merge took its place is no longer counted as a segment without a receipt.
"""

import os
import shutil
import time

from cli_testlib import Cli

import trailgrep.engine
from trailgrep.engine.chunk import store


def events(tag, number):
    return [{"_time": "2026-12-20T10:00:%02dZ" % (place % 60), "_type": "custom:json",
             "tag": tag, "n": place} for place in range(number)]


def chunk_cli(tmp_path, names=("main",), **options):
    """`(cli, engine, root)`: a command runner on Trailgrep's own engine in its data
    directory, with twelve events in each of the indexes."""
    opened = {}

    def factory(url):
        if url not in opened:
            opened[url] = trailgrep.engine.open_engine("chunk", url, scan_workers=0,
                                                       search_nodes=(), **options)
        return opened[url]

    cli = Cli(tmp_path, engine_factory=factory)
    root = os.path.join(cli.data_dir, "chunks")
    engine = factory(root)
    for name in names:
        engine.create_index(name)
        engine.ingest(name, events(name, 12))
    return cli, engine, root


def folder_of(root, name):
    return os.path.join(root, "trailgrep-" + name)


def test_verify_fails_for_a_copy_that_came_without_the_settings_of_its_index(tmp_path):
    cli, engine, root = chunk_cli(tmp_path)
    whole = cli.ok("engine", "verify", "--deep", "--json").json()
    assert whole["ok"] and [row["events"] for row in whole["indexes"]] == [12]
    os.unlink(os.path.join(folder_of(root, "main"), "index.json"))

    shown = cli.run("engine", "verify", "--deep")
    assert shown.code == 1 and "No indexes to verify" not in shown.out
    assert "main" in shown.out and "FAILED" in shown.out and "index.json" in shown.out
    answer = cli.run("engine", "verify", "--deep", "--json")
    assert answer.code == 1
    report = answer.json()
    assert report["ok"] is False
    (row,) = report["indexes"]
    assert (row["index"], row["ok"], row["error"]) == ("main", False, "SettingsMissing")
    assert root not in answer.out, "no path of the store is printed"


def test_verify_names_an_index_without_settings_beside_a_good_one(tmp_path):
    cli, engine, root = chunk_cli(tmp_path, names=("main", "audit"))
    os.unlink(os.path.join(folder_of(root, "audit"), "index.json"))
    answer = cli.run("engine", "verify", "--deep", "--json")
    assert answer.code == 1
    rows = dict((row["index"], row) for row in answer.json()["indexes"])
    assert sorted(rows) == ["audit", "main"]
    assert rows["main"]["ok"] and rows["main"]["events"] == 12
    assert not rows["audit"]["ok"] and rows["audit"]["error"] == "SettingsMissing"
    # Asked for one index, the command verifies that one.
    assert cli.ok("engine", "verify", "--index", "main", "--json").json()["ok"]
    assert cli.run("engine", "verify", "--index", "audit", "--json").code == 1


def test_verify_passes_when_the_settings_are_back(tmp_path):
    cli, engine, root = chunk_cli(tmp_path)
    settings = os.path.join(folder_of(root, "main"), "index.json")
    shutil.copy2(settings, str(tmp_path / "kept.json"))
    os.unlink(settings)
    assert cli.run("engine", "verify").code == 1
    shutil.copy2(str(tmp_path / "kept.json"), settings)
    report = cli.ok("engine", "verify", "--deep", "--json").json()
    assert report["ok"] and [row["events"] for row in report["indexes"]] == [12]


def test_verify_of_an_engine_that_holds_nothing_passes(tmp_path):
    cli, engine, root = chunk_cli(tmp_path, names=())
    assert cli.ok("engine", "verify").out.strip() == "No indexes to verify."
    # A folder under the name of an index that holds no segment is not an index
    # that lost its settings, and neither is a file.
    os.makedirs(folder_of(root, "empty"))
    with open(folder_of(root, "afile"), "wb") as out:
        out.write(b"")
    report = cli.ok("engine", "verify", "--json").json()
    assert report["ok"] and report["indexes"] == []


def test_what_a_deleted_index_left_in_a_bucket_is_not_an_index_without_settings(tmp_path):
    cli, engine, root = chunk_cli(tmp_path, as_bucket=True, lease_settle=0,
                                  cache_dir=str(tmp_path / "cache"))
    (segment,) = [name for name in os.listdir(folder_of(root, "main")) if name.endswith(".tgs")]
    kept = str(tmp_path / segment)
    shutil.copy2(os.path.join(folder_of(root, "main"), segment), kept)
    assert engine.unlisted_indexes() == []
    engine.delete_index("main")
    # An upload that arrives after the index was deleted: the mark of the deletion
    # says that nothing is missing here.
    os.makedirs(folder_of(root, "main"), exist_ok=True)
    shutil.copy2(kept, os.path.join(folder_of(root, "main"), segment))
    assert engine.unlisted_indexes() == []
    assert cli.ok("engine", "verify", "--json").json()["ok"]

    # The same segment under a name that never had settings is a copy without them.
    os.makedirs(folder_of(root, "audit"))
    shutil.copy2(kept, os.path.join(folder_of(root, "audit"), segment))
    assert engine.unlisted_indexes() == ["audit"]
    answer = cli.run("engine", "verify", "--json")
    assert answer.code == 1
    assert [(row["index"], row["error"]) for row in answer.json()["indexes"]] == [
        ("audit", "SettingsMissing")]


def lose_the_record(root, name="main"):
    for item in os.listdir(folder_of(root, name)):
        if item.startswith("commit."):
            os.unlink(os.path.join(folder_of(root, name), item))


def test_repair_without_record_lists_the_segments_it_took_without_a_receipt(tmp_path,
                                                                            monkeypatch):
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.02)    # the record is gone
    cli, engine, root = chunk_cli(tmp_path)
    lose_the_record(root)
    assert cli.run("engine", "repair", "--index", "main").code == 1
    shown = cli.ok("engine", "repair", "--index", "main", "--without-record").out
    assert "main: kept in the index 1 segment of new events (12 events) that have no " \
        "receipt" in shown
    lose_the_record(root)
    report = cli.ok("engine", "repair", "--index", "main", "--without-record", "--json").json()
    (row,) = report["indexes"]
    assert [item["events"] for item in row["assumed"]] == [12]
    # An index that has its record takes nothing on trust, and says nothing of it.
    again = cli.ok("engine", "repair", "--index", "main", "--json").json()
    assert "assumed" not in again["indexes"][0]
    assert "kept in the index" not in cli.ok("engine", "repair", "--index", "main").out


def test_repair_does_not_count_a_merged_segment_that_is_stored_again(tmp_path):
    cli, engine, root = chunk_cli(tmp_path)
    folder = folder_of(root, "main")
    (first,) = [name for name in os.listdir(folder) if name.endswith(".tgs")]
    kept = str(tmp_path / first)
    shutil.copy2(os.path.join(folder, first), kept)
    for tag in ("b", "c"):
        engine.ingest("main", events(tag, 5))
        engine.compact("main")
    assert first not in os.listdir(folder)
    shutil.copy2(kept, os.path.join(folder, first))
    old = time.time() - 3600
    os.utime(os.path.join(folder, first), (old, old))

    report = cli.ok("engine", "verify", "--index", "main", "--deep", "--json").json()
    assert report["ok"] and report["indexes"][0]["events"] == 22
    told = cli.ok("engine", "repair", "--index", "main").out
    assert "without a receipt" not in told and "nothing was lost" in told
    done = cli.ok("engine", "repair", "--index", "main", "--unacknowledged", "adopt").out
    assert "took in" not in done
    report = cli.ok("engine", "verify", "--index", "main", "--deep", "--json").json()
    assert report["ok"] and report["indexes"][0]["events"] == 22


def test_verify_and_repair_say_that_a_copy_holds_an_older_commit_record(tmp_path, monkeypatch):
    """A copy with an older commit record and the merged segment of a newer one, and
    not the newer record. Read by the record it has, the index is 12 events of 20:
    `verify` printed ok for the 12, `repair` printed that nothing was lost, and an
    hour later the merged segment was removed as one nobody had committed."""
    monkeypatch.setattr(store, "RECEIPT_WAIT_SECONDS", 0.02)    # the record is behind
    cli, engine, root = chunk_cli(tmp_path)
    folder = folder_of(root, "main")
    engine.compact("main")              # a commit record names the first segment
    kept = {}
    for name in os.listdir(folder):
        if name.startswith("commit.") or name.endswith(".tgs"):
            with open(os.path.join(folder, name), "rb") as handle:
                kept[name] = handle.read()
    assert len(kept) == 2
    for tag in ("b", "c"):
        engine.ingest("main", events(tag, 4))
        engine.compact("main")
    (merged,) = [name for name in os.listdir(folder) if name.endswith(".tgs")]
    assert cli.ok("engine", "verify", "--json").json()["indexes"][0]["events"] == 20
    lose_the_record(root)
    for name, data in kept.items():
        with open(os.path.join(folder, name), "wb") as out:
            out.write(data)
    stored = sorted(os.listdir(folder))

    shown = cli.run("engine", "verify", "--deep")
    assert shown.code == 1 and "FAILED" in shown.out
    assert "Can be read in two ways. Run engine repair to see why." in shown.out
    answer = cli.run("engine", "verify", "--deep", "--json")
    assert answer.code == 1
    (row,) = answer.json()["indexes"]
    assert (row["ok"], row["events"], row["unresolved"]) == (False, 12, 1)
    assert merged[:-len(".tgs")] in row["undecided"][0]

    for options in ((), ("--unacknowledged", "adopt"), ("--unacknowledged", "drop")):
        told = cli.run("engine", "repair", "--index", "main", *options)
        said = told.out + told.err
        assert told.code == 1 and "nothing was lost" not in said
        # In full, not cut as a cell of the table is: what was found, and the choices.
        assert merged[:-len(".tgs")] + " (20 events" in said
        assert "Nothing was changed" in said and "--without-record" in said
        assert sorted(os.listdir(folder)) == stored

    # One of the choices: go on by what the segments say.
    lose_the_record(root)
    cli.ok("engine", "repair", "--index", "main", "--without-record")
    report = cli.ok("engine", "verify", "--deep", "--json").json()
    assert report["ok"] and report["indexes"][0]["events"] == 20
    assert "undecided" not in report["indexes"][0]


def test_verify_and_repair_name_deleted_events_that_a_copy_stores_again(tmp_path, monkeypatch):
    """A segment all of whose events were deleted, stored again with its receipt by
    a copy that keeps what the index removed: the events were searched again,
    `verify --deep` printed ok and `repair` that nothing was lost."""
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)      # a receipt until a record names it
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)    # no two minutes between the two
    cli, engine, root = chunk_cli(tmp_path)
    folder = folder_of(root, "main")
    before = set(os.listdir(folder))
    engine.ingest("main", events("secret", 4))
    kept = {}
    for name in set(os.listdir(folder)) - before:
        with open(os.path.join(folder, name), "rb") as handle:
            kept[name] = handle.read()
    (segment,) = [name for name in kept if name.endswith(".tgs")]
    assert len(kept) == 2, "the segment and its receipt"
    while int(time.time() * 1000) <= int(segment[:13], 16) + 1:
        pass                                # a deletion is stamped in milliseconds
    engine.delete_matching("main", 'tag:"secret"')
    for tag in ("b", "c"):                  # two records later none says what was removed
        engine.ingest("main", events(tag, 4))
        engine.compact("main")
    assert not set(kept) & set(os.listdir(folder))
    for name, data in kept.items():
        with open(os.path.join(folder, name), "wb") as out:
            out.write(data)

    shown = cli.run("engine", "verify", "--index", "main")
    assert shown.code == 1 and "FAILED" in shown.out
    assert "Holds events that were deleted. Make the deletion again." in shown.out
    (row,) = cli.run("engine", "verify", "--index", "main", "--deep", "--json").json()["indexes"]
    assert (row["ok"], row["unresolved"]) == (False, 1)
    assert [(item["segment"], item["events"], item["query"])
            for item in row["deleted_events"]] == [(segment[:-len(".tgs")], 4, 'tag:"secret"')]

    told = cli.ok("engine", "repair", "--index", "main")
    assert "main: 1 segment of the index holds 4 events that match a deletion made after " \
        "the segment was written (tag:\"secret\")" in told.out
    assert "Make the deletion again to remove them" in told.out
    (row,) = cli.ok("engine", "repair", "--index", "main", "--json").json()["indexes"]
    assert [item["events"] for item in row["deleted_events"]] == [4]
    assert set(kept) <= set(os.listdir(folder)), "repair removes nothing of it"

    engine.delete_matching("main", 'tag:"secret"')
    report = cli.ok("engine", "verify", "--index", "main", "--deep", "--json").json()
    assert report["ok"] and report["indexes"][0]["events"] == 20
    assert "deleted_events" not in report["indexes"][0]
    assert "holds" not in cli.ok("engine", "repair", "--index", "main").out
