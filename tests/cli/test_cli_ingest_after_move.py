"""`trailgrep ingest` after `trailgrep engine move`, and after the other things that are
done to an index without ingesting into it.

The copy `engine move` makes is another index than the one the files went into: its
engine gives it an identity of its own. The command once took it for an index that
held nothing of what it had written down, read every file again, and the copy held
every event twice. Now a copy that verified is told which index it is a copy of, and
as of when; the command gives it the records of that index up to then, and from then
on each of the two has its own. So the first run for the copy stores nothing again,
and a file that reached only one of the two is still read for the other.

The engines are the built-in engine in folders of their own, opened anew for every
command, as a command of its own does.
"""

import json
import os
import shutil

import pytest
from cli_testlib import NOW, Cli

import trailgrep.engine
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine

THREE = ["203.0.113.10", "203.0.113.20", "203.0.113.30"]
FOUR = THREE + ["203.0.113.40"]


def line(minute, day=24):
    return json.dumps({"timestamp": "2026-12-%02dT09:%02d:00Z" % (day, minute),
                       "msg": "sign-in", "user": "alice",
                       "src_ip": "203.0.113.%d" % minute})


def add_file(cli, name, minutes, day=24):
    path = cli.write("logs/" + name, "\n".join(line(minute, day) for minute in minutes) + "\n")
    os.utime(path, (NOW - 1800, NOW - 1800))


def deployment(tmp_path):
    """A command line whose engine is the built-in engine in the folder `--engine-url`
    names, and a folder with one file of three invented sign-ins."""
    cli = Cli(tmp_path, engine_factory=lambda url: ChunkEngine(url, scan_workers=0))
    add_file(cli, "app.jsonl", (10, 20, 30))
    return cli, str(tmp_path / "logs")


def ingest(cli, engine_url, folder):
    return cli.ok("--engine", "chunk", "--engine-url", engine_url, "ingest", folder,
                  "--source", "custom:json", "--index", "app-logs", "--json").json()


def move(cli, source, target, *more):
    return cli.run("--engine", "chunk", "--engine-url", source, "engine", "move",
                   "--to", "chunk", "--to-url", target, *more)


def moved(cli, source, target, *more):
    done = move(cli, source, target, *more)
    assert done.code == 0 and "Every index verified" in done.out, done
    return done


def stored(engine_url):
    found = ChunkEngine(engine_url, scan_workers=0).search(
        ["app-logs"], {"size": 100, "query": {"match_all": {}}})
    return sorted(hit["_source"]["src_ip"] for hit in found["hits"]["hits"])


def nothing_new(answer):
    return (answer["objects"], answer["events"]) == (0, 0) and "index_replaced" not in answer


@pytest.fixture
def engines(tmp_path):
    return str(tmp_path / "old-engine"), str(tmp_path / "new-engine")


def test_the_first_run_for_the_copy_stores_nothing_again(tmp_path, engines):
    """Move as the page says, switch over, and run the ingest command of every day.
    No file is new: the copy holds each event once, and so does the engine the files
    went into, however often the command is run for either."""
    cli, folder = deployment(tmp_path)
    old, new = engines
    assert ingest(cli, old, folder)["events"] == 3
    moved(cli, old, new)
    assert stored(new) == THREE

    after = ingest(cli, new, folder)                     # the switch: the new engine
    assert stored(new) == THREE, (
        "the copy held each of the 3 events once; after the next `trailgrep ingest` "
        "(no new file) it holds %d. The command answered %r" % (len(stored(new)), after))
    assert nothing_new(after) and after["index_created"] is False
    for engine_url in (old, new, old, new):
        assert nothing_new(ingest(cli, engine_url, folder))
    assert stored(old) == THREE and stored(new) == THREE


def test_the_command_says_that_the_files_were_ingested_before(tmp_path, engines):
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    moved(cli, old, new)
    said = cli.ok("--engine", "chunk", "--engine-url", new, "ingest", folder,
                  "--source", "custom:json", "--index", "app-logs").out
    assert "were ingested before" in said
    assert "is not the one" not in said and "ingested again" not in said


def test_a_file_that_reached_one_of_the_two_is_read_for_the_other(tmp_path, engines):
    """After the move each index has records of its own. What was ingested into the
    engine in use after it was copied is not in the copy, and what the copy got after
    the switch is not in the engine that was left: going back gets it once."""
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    moved(cli, old, new)
    add_file(cli, "late.jsonl", (40,))
    assert ingest(cli, old, folder)["events"] == 1       # after the copy was made

    first = ingest(cli, new, folder)                     # the copy lacks it, and only it
    assert (first["objects"], first["events"]) == (1, 1) and "index_replaced" not in first
    assert stored(new) == FOUR

    add_file(cli, "later.jsonl", (50,))
    assert ingest(cli, new, folder)["events"] == 1       # after the switch
    back = ingest(cli, old, folder)                      # "go back if you must"
    assert (back["objects"], back["events"]) == (1, 1)
    five = FOUR + ["203.0.113.50"]
    assert stored(old) == five and stored(new) == five
    assert nothing_new(ingest(cli, old, folder)) and nothing_new(ingest(cli, new, folder))


def test_a_copy_of_a_copy_is_known_through_the_one_between(tmp_path, engines):
    """The command never ran for the engine in the middle: the third index names it,
    and behind it the index the files went into."""
    cli, folder = deployment(tmp_path)
    old, new = engines
    third = str(tmp_path / "third-engine")
    ingest(cli, old, folder)
    moved(cli, old, new)
    moved(cli, new, third)
    assert nothing_new(ingest(cli, third, folder))
    assert stored(third) == THREE
    assert nothing_new(ingest(cli, new, folder)) and stored(new) == THREE


def test_a_move_that_is_run_again_hands_on_what_it_copied_then(tmp_path, engines):
    """The engine in use got a file after the first move, and the move is run again
    for the missing day. The copy holds that file from then on, and is not sent it."""
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    moved(cli, old, new)
    assert nothing_new(ingest(cli, new, folder))
    add_file(cli, "next-day.jsonl", (40,), day=25)
    assert ingest(cli, old, folder)["events"] == 1

    again = moved(cli, old, new)                         # copies the one missing day
    assert stored(new) == FOUR, again.out
    assert nothing_new(ingest(cli, new, folder))
    assert stored(new) == FOUR and stored(old) == FOUR


def test_going_back_by_a_move_in_the_other_direction(tmp_path, engines):
    """What arrived after the switch is brought back with `--force`, which deletes the
    index on the engine that was left and copies it whole. That index is a new one,
    and a copy: the command reads nothing again for it."""
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    moved(cli, old, new)
    add_file(cli, "late.jsonl", (40,))
    assert ingest(cli, new, folder)["events"] == 1

    moved(cli, new, old, "--force")
    assert stored(old) == FOUR
    assert nothing_new(ingest(cli, old, folder)) and stored(old) == FOUR
    assert nothing_new(ingest(cli, new, folder)) and stored(new) == FOUR


def test_an_index_that_did_not_verify_is_no_copy(tmp_path, engines):
    """The new engine already had an index of the name with other events. The move
    says that it differs and writes nothing; the command is not told of a copy, and
    reads every file for that index."""
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    other = Cli(tmp_path / "other", engine_factory=lambda url: ChunkEngine(url, scan_workers=0))
    add_file(other, "theirs.jsonl", (55,))
    ingest(other, new, str(tmp_path / "other" / "logs"))

    refused = move(cli, old, new)
    assert refused.code == 1 and "differs" in refused.out
    first = ingest(cli, new, folder)
    assert (first["events"], first["index_replaced"]) == (3, True)
    assert stored(new) == THREE + ["203.0.113.55"]


def test_a_copy_that_was_deleted_and_made_again_gets_every_file(tmp_path, engines):
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    moved(cli, old, new)
    assert nothing_new(ingest(cli, new, folder))

    ChunkEngine(new, scan_workers=0).delete_index("app-logs")
    made = ingest(cli, new, folder)                      # the command creates it
    assert (made["index_created"], made["index_replaced"], made["events"]) == (True, True, 3)
    assert stored(new) == THREE

    ChunkEngine(new, scan_workers=0).delete_index("app-logs")
    ChunkEngine(new, scan_workers=0).create_index("app-logs")
    again = ingest(cli, new, folder)                     # somebody else created it
    assert (again["index_created"], again["index_replaced"], again["events"]) == (
        False, True, 3)
    assert stored(new) == THREE and stored(old) == THREE
    assert nothing_new(ingest(cli, old, folder))


def test_a_copy_of_the_folder_of_the_engine_is_the_same_index(tmp_path, engines):
    """Copied with the file system, to another disk or from a backup: the index keeps
    its identity, which is in its settings, and the command reads nothing again."""
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    shutil.copytree(old, new)
    assert nothing_new(ingest(cli, new, folder)) and stored(new) == THREE
    shutil.rmtree(old)
    shutil.copytree(new, old)                            # and put back
    assert nothing_new(ingest(cli, old, folder)) and stored(old) == THREE


def saved(cli, tmp_path):
    """A backup of the data directory, which is one of a deployment: it has the
    database of the server beside what the ingest command remembers."""
    cli.ok("index", "list")
    backup = str(tmp_path / "backup.tar.gz")
    cli.ok("backup", backup)
    return backup


def test_a_data_directory_that_was_backed_up_and_restored_knows_the_copy(tmp_path, engines):
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    moved(cli, old, new)
    assert nothing_new(ingest(cli, new, folder))
    backup = saved(cli, tmp_path)
    cli.ok("restore", backup, "--force")

    for engine_url in (new, old):
        assert nothing_new(ingest(cli, engine_url, folder))
    assert stored(old) == THREE and stored(new) == THREE


def test_a_data_directory_restored_from_before_the_move_knows_the_copy(tmp_path, engines):
    """The backup is older than the move. What says that the new index is a copy is
    in the index, not in the data directory."""
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    backup = saved(cli, tmp_path)
    moved(cli, old, new)
    cli.ok("restore", backup, "--force")
    assert nothing_new(ingest(cli, new, folder)) and stored(new) == THREE


def test_merging_and_repairing_an_index_leave_it_the_same_index(tmp_path, engines):
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    add_file(cli, "late.jsonl", (40,))
    ingest(cli, old, folder)                             # a second segment to merge
    moved(cli, old, new)
    for engine_url in (old, new):
        cli.ok("--engine", "chunk", "--engine-url", engine_url, "engine", "compact")
        cli.ok("--engine", "chunk", "--engine-url", engine_url, "engine", "repair",
               "--index", "app-logs")
        assert nothing_new(ingest(cli, engine_url, folder)), engine_url
        assert stored(engine_url) == FOUR
    new_engine = ChunkEngine(new, scan_workers=0)
    assert [entry["uid"] for entry in new_engine.index_origins("app-logs")] == [
        ChunkEngine(old, scan_workers=0).index_uid("app-logs")]


def test_changing_the_retention_of_a_copy_leaves_it_a_copy(tmp_path, engines):
    cli, folder = deployment(tmp_path)
    old, new = engines
    ingest(cli, old, folder)
    moved(cli, old, new)
    ChunkEngine(new, scan_workers=0).set_retention("app-logs", 3650)
    assert nothing_new(ingest(cli, new, folder)) and stored(new) == THREE


# ------------------------------------------------- an engine that cannot be told


class Plain(FakeEngine):
    """An engine with no place to keep where an index was copied from."""

    index_origins = None
    set_index_origins = None


@pytest.fixture
def services(monkeypatch):
    """Two services, each one fake engine: `spare` keeps what it is told, `plain`
    cannot be told."""
    opened = {"http://spare.example.com:9280": FakeEngine(),
              "http://plain.example.com:9280": Plain()}
    monkeypatch.setattr(trailgrep.engine, "open_engine",
                        lambda provider=None, url=None, environ=None, **options:
                        opened[url.rstrip("/")])
    trailgrep.engine.register_provider("spare", FakeEngine, "http://spare.example.com:9280")
    trailgrep.engine.register_provider("plain", Plain, "http://plain.example.com:9280")
    yield opened
    trailgrep.engine.unregister_provider("spare")
    trailgrep.engine.unregister_provider("plain")


def service_cli(tmp_path, services):
    cli = Cli(tmp_path, engine_factory=lambda url: services[url.rstrip("/")])
    add_file(cli, "app.jsonl", (10, 20, 30))
    for engine in services.values():
        engine.commits_immediately = True    # what the fake does, said for the move
    return cli, str(tmp_path / "logs")


def held(engine):
    return sorted(event["src_ip"] for event in engine.events("app-logs"))


def on(cli, provider, *words):
    return cli.ok("--engine", provider, *words)


INGEST = ("--source", "custom:json", "--index", "app-logs", "--json")


def test_an_engine_that_cannot_be_told_has_it_kept_in_the_data_directory(tmp_path, services):
    """`trailgrep engine move` writes down beside the records of the files what the
    engine has no place for, and the command that works on that data directory reads
    it there."""
    cli, folder = service_cli(tmp_path, services)
    plain = services["http://plain.example.com:9280"]
    assert on(cli, "spare", "ingest", folder, *INGEST).json()["events"] == 3
    done = on(cli, "spare", "engine", "move", "--to", "plain", "--index", "app-logs")
    assert "Every index verified" in done.out and held(plain) == THREE

    first = on(cli, "plain", "ingest", folder, *INGEST).json()
    assert nothing_new(first) and held(plain) == THREE
    assert nothing_new(on(cli, "spare", "ingest", folder, *INGEST).json())


def test_the_move_says_what_it_handed_on_and_where_it_is_kept(tmp_path, services):
    cli, folder = service_cli(tmp_path, services)
    spare = services["http://spare.example.com:9280"]
    on(cli, "spare", "ingest", folder, *INGEST)
    told = on(cli, "spare", "engine", "move", "--to", "plain", "--index", "app-logs",
              "--json").json()["indexes"][0]
    assert told["origins_kept"] is False
    assert [entry["uid"] for entry in told["origins"]] == [spare.index_uid("app-logs")]

    # Back again, with the index copied whole: the engine that can be told is told of
    # the one that cannot, and what that one is a copy of is in the data directory.
    # The command never ran for the engine in the middle.
    plain = services["http://plain.example.com:9280"]
    back = on(cli, "plain", "engine", "move", "--to", "spare", "--index", "app-logs",
              "--force", "--json").json()["indexes"][0]
    assert back["origins_kept"] is True
    assert [entry["uid"] for entry in spare.index_origins("app-logs")] == [
        plain.index_uid("app-logs")]
    assert nothing_new(on(cli, "spare", "ingest", folder, *INGEST).json())
    assert held(spare) == THREE
