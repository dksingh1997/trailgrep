"""`trailgrep engine show`, `trailgrep engine move` and `trailgrep engine compact`.

Nothing opens a socket: every address stands for one fake engine. The engine in use
comes from the command line's `engine_factory`, and the engine to move to from
`trailgrep.engine.open_engine`, which is replaced here by a function that hands out the
fake engine at the address it is given. The deployment is on a fake Quickwit, and the
second service to move to and from is `spare`, a provider registered for the test the
way a provider of one's own is. `engine compact` is for Trailgrep's own engine and runs
on a real one, in the data directory of the test.
"""

import os
from pathlib import Path

import pytest
from cli_testlib import Cli, events, one_error

import trailgrep.engine
from trailgrep.engine.fake import FakeEngine

QUICKWIT_URL = "http://127.0.0.1:7280"
SPARE_URL = "http://127.0.0.1:9280"


class Engines(object):
    """One fake engine per address."""

    def __init__(self):
        self.opened = {}
        self.kinds = {}     # address -> the class to make the engine at that address from
        self.asked = []     # every `open_engine` call as (provider, address)

    def at(self, url):
        url = url.rstrip("/")
        if url not in self.opened:
            self.opened[url] = self.kinds.get(url, FakeEngine)()
        return self.opened[url]

    def open_engine(self, provider=None, url=None, environ=None, **options):
        if ":" not in provider and provider not in trailgrep.engine.provider_names():
            raise ValueError("unknown search engine provider %r" % (provider,))
        self.asked.append((provider, url))
        return self.at(url)


class Down(FakeEngine):
    def health(self):
        return False


class Lossy(FakeEngine):
    """Says it took every event and keeps all but the first of each request."""

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        FakeEngine.ingest(self, name, events[1:], commit, retries)
        return {"ingested": len(events), "rejected": 0}


@pytest.fixture
def engines(monkeypatch):
    found = Engines()
    monkeypatch.setattr(trailgrep.engine, "open_engine", found.open_engine)
    trailgrep.engine.register_provider("spare", FakeEngine, SPARE_URL)
    yield found
    trailgrep.engine.unregister_provider("spare")


@pytest.fixture
def cli(tmp_path, engines):
    """A command runner whose deployment is on a fake Quickwit with two indexes."""
    runner = Cli(tmp_path, engine_factory=engines.at)
    runner.env["TRAILGREP_ENGINE"] = "quickwit"
    source = engines.at(QUICKWIT_URL)
    source.create_index("main", profile="lean")
    source.ingest("main", events())
    source.set_retention("main", 30)
    source.create_index("audit", profile="full")
    source.ingest("audit", events()[:2])
    runner.source = source
    return runner


def ids(engine, name):
    return sorted((event["_time"], event["msg"]) for event in engine.events(name))


# --------------------------------------------------------------------------------- show


def test_show_names_the_provider_the_address_and_the_indexes_with_their_counts(cli):
    result = cli.ok("engine", "show")
    lines = result.out.splitlines()
    assert lines[0].split() == ["provider", "quickwit"]
    assert lines[1].split() == ["address", QUICKWIT_URL]
    assert lines[2].split() == ["answers", "yes"]
    assert ["audit", "2", "full"] in [line.split() for line in lines]
    assert ["main", "6", "lean"] in [line.split() for line in lines]

    assert "chunk reader" not in result.out, "a row of the built-in engine alone"
    assert "chunk writer" not in result.out

    found = cli.ok("engine", "show", "--json").json()
    assert "chunk_reader" not in found and "chunk_writer" not in found
    assert found["provider"] == "quickwit" and found["url"] == QUICKWIT_URL
    assert found["answers"] is True and found["index_prefix"] == "trailgrep-"
    assert found["indexes"] == [{"index": "audit", "documents": 2, "profile": "full"},
                                {"index": "main", "documents": 6, "profile": "lean"}]


def test_show_follows_the_settings_of_the_deployment(cli, engines):
    engines.at(SPARE_URL).add("elsewhere", events()[:1])
    found = cli.ok("engine", "show", "--json", env={"TRAILGREP_ENGINE": "spare"}).json()
    assert (found["provider"], found["url"]) == ("spare", SPARE_URL)
    assert [item["index"] for item in found["indexes"]] == ["elsewhere"]

    engines.at("http://search.example.com:9280").add("far", events()[:3])
    found = cli.ok("engine", "show", "--json", "--engine-url",
                   "http://search.example.com:9280/",
                   env={"TRAILGREP_ENGINE": "spare"}).json()
    assert found["url"] == "http://search.example.com:9280"
    assert found["indexes"] == [{"index": "far", "documents": 3, "profile": "full"}]


def test_the_engine_option_names_the_engine_in_use(cli, engines):
    engines.at(SPARE_URL).add("elsewhere", events()[:1])
    found = cli.ok("--engine", "spare", "engine", "show", "--json").json()
    assert (found["provider"], found["url"]) == ("spare", SPARE_URL)
    # Moving back: from the spare engine, named on the command line, to Quickwit.
    result = cli.ok("--engine", "spare", "engine", "move", "--to", "quickwit",
                    "--index", "elsewhere")
    assert "Moving from spare at %s to quickwit at %s." % (SPARE_URL, QUICKWIT_URL) \
        in result.out
    assert engines.asked == [("quickwit", QUICKWIT_URL)]
    assert len(engines.at(QUICKWIT_URL).events("elsewhere")) == 1


def test_show_fails_when_the_engine_does_not_answer(cli, engines):
    engines.kinds["http://down.example.com:7280"] = Down
    result = cli.run("engine", "show", "--engine-url", "http://down.example.com:7280")
    one_error(result, 1, "does not answer", "http://down.example.com:7280")
    assert ["answers", "no"] in [line.split() for line in result.out.splitlines()]


def test_the_commands_do_not_work_through_a_server(cli):
    for words in (("engine", "show"), ("engine", "move", "--to", "spare")):
        result = cli.run("--api-url", "http://server.example.com:8280", *words)
        one_error(result, 2, "without --api-url")


# --------------------------------------------------------------------------------- move


def test_move_copies_every_index_verifies_it_and_names_the_two_settings(cli, engines):
    result = cli.ok("engine", "move", "--to", "spare")
    target = engines.at(SPARE_URL)

    assert target.list_indexes() == ["audit", "main"]
    assert ids(target, "main") == ids(cli.source, "main") and len(ids(target, "main")) == 6
    assert ids(target, "audit") == ids(cli.source, "audit")
    assert target.index_caps("main").profile == "lean" and target.retention("main") == 30
    assert target.index_caps("audit").profile == "full"

    out = result.out
    assert "Moving from quickwit at %s to spare at %s." % (QUICKWIT_URL, SPARE_URL) \
        in out
    rows = [line.split() for line in out.splitlines()]
    assert ["main", "6", "lean", "30", "days", "no", "copy"] in rows            # the plan
    assert ["main", "moved", "6", "6", "1", "verified"] in rows                 # the result
    assert ["audit", "moved", "2", "2", "1", "verified"] in rows
    assert "NOT VERIFIED" not in out
    plan_at, result_at = out.index("ON TARGET"), out.index("DAYS COMPARED")
    assert plan_at < result_at < out.index("Every index verified")
    assert "  engine: spare\n  engine_url: %s\n" % SPARE_URL in out
    assert "TRAILGREP_ENGINE=spare" in out
    assert "TRAILGREP_ENGINE_URL=%s" % SPARE_URL in out
    assert "restart the server" in out
    assert "note: main: 6 of 6 events copied" in result.err
    assert result.error_lines == []
    # The engine in use still holds everything.
    assert len(cli.source.events("main")) == 6 and len(cli.source.events("audit")) == 2


def test_move_as_json_reports_the_plan_the_result_and_the_settings(cli):
    found = cli.ok("engine", "move", "--to", "spare", "--to-url",
                   "http://search.example.com:9280/", "--json").json()
    assert found["ok"] is True and found["dry_run"] is False
    assert found["source"] == {"provider": "quickwit", "url": QUICKWIT_URL}
    assert found["target"] == {"provider": "spare",
                               "url": "http://search.example.com:9280"}
    assert found["settings"] == {"engine": "spare",
                                 "engine_url": "http://search.example.com:9280"}
    assert [(entry["index"], entry["action"]) for entry in found["plan"]] == \
        [("audit", "copy"), ("main", "copy")]
    assert [(report["index"], report["status"], report["ok"], report["target_documents"])
            for report in found["indexes"]] == [("audit", "moved", True, 2),
                                                ("main", "moved", True, 6)]


def test_a_dry_run_shows_the_plan_and_writes_nothing(cli, engines):
    result = cli.ok("engine", "move", "--to", "spare", "--dry-run")
    assert ["main", "6", "lean", "30", "days", "no", "copy"] in \
        [line.split() for line in result.out.splitlines()]
    assert "nothing was written" in result.out and "verified" not in result.out
    assert engines.at(SPARE_URL).list_indexes() == []
    found = cli.ok("engine", "move", "--to", "spare", "--dry-run", "--json").json()
    assert found["dry_run"] is True and found["indexes"] == []
    assert len(found["plan"]) == 2


def test_only_the_named_indexes_are_moved(cli, engines):
    cli.ok("engine", "move", "--to", "spare", "--index", "main")
    assert engines.at(SPARE_URL).list_indexes() == ["main"]
    result = cli.run("engine", "move", "--to", "spare", "--index", "nosuch")
    one_error(result, 2, "--index", "nosuch")


def test_a_second_run_copies_nothing_and_still_verifies(cli, engines):
    cli.ok("engine", "move", "--to", "spare")
    result = cli.ok("engine", "move", "--to", "spare")
    rows = [line.split() for line in result.out.splitlines()]
    assert ["main", "6", "lean", "30", "days", "6", "events", "compare,", "already",
            "there"] in rows
    assert ["main", "skipped", "6", "6", "1", "verified"] in rows
    assert len(engines.at(SPARE_URL).events("main")) == 6


def test_moving_onto_the_engine_in_use_is_refused(cli, engines):
    one_error(cli.run("engine", "move", "--to", "quickwit"), 2, "already uses", QUICKWIT_URL)
    one_error(cli.run("engine", "move", "--to", "quickwit", "--to-url", QUICKWIT_URL + "/"),
              2, "already uses")
    # The same provider at another address is another engine.
    cli.ok("engine", "move", "--to", "quickwit", "--to-url", "http://new.example.com:7280")
    assert engines.at("http://new.example.com:7280").list_indexes() == \
        ["audit", "main"]


def test_the_engine_in_use_under_another_address_is_refused_and_keeps_its_events(cli, engines):
    engines.opened["http://localhost:7280"] = cli.source     # two addresses, one engine
    result = cli.run("engine", "move", "--to", "quickwit", "--to-url",
                     "http://localhost:7280", "--force")
    one_error(result, 1, "same engine", "--to-url")
    assert cli.source.list_indexes() == ["audit", "main"]
    assert len(cli.source.events("main")) == 6 and len(cli.source.events("audit")) == 2
    assert "verified" not in result.out


def test_an_unknown_provider_is_a_usage_error(cli):
    one_error(cli.run("engine", "move", "--to", "nosuchengine"), 2, "nosuchengine",
              "chunk, quickwit")
    assert cli.run("engine", "move").code == 2          # --to is required


def test_an_index_that_does_not_verify_fails_the_command(cli, engines):
    engines.kinds[SPARE_URL] = Lossy
    result = cli.run("engine", "move", "--to", "spare")
    one_error(result, 1, "did not verify", "audit", "main", "still uses quickwit")
    rows = [line.split() for line in result.out.splitlines()]
    assert ["main", "moved", "6", "5", "1", "NOT", "VERIFIED"] in rows
    assert "main: the source holds 6 events and the target 5" in result.out
    assert "Every index verified" not in result.out
    assert "Keep the settings as they are" in result.out

    found = cli.run("engine", "move", "--to", "spare", "--force", "--json")
    assert found.code == 1 and found.json()["ok"] is False


def test_a_half_copied_index_needs_force(cli, engines):
    target = engines.at(SPARE_URL)
    target.create_index("main", profile="lean")
    target.ingest("main", events()[:2])

    result = cli.run("engine", "move", "--to", "spare")
    one_error(result, 1, "did not verify", "main")
    assert ["main", "differs", "6", "2", "0", "NOT", "VERIFIED"] in \
        [line.split() for line in result.out.splitlines()]
    assert "--force" in result.out and len(target.events("main")) == 2
    assert target.list_indexes() == ["audit", "main"]     # the other index was moved

    cli.ok("engine", "move", "--to", "spare", "--force")
    assert ids(target, "main") == ids(cli.source, "main")


def test_nothing_is_copied_when_an_engine_does_not_answer(cli, engines):
    engines.kinds["http://down.example.com:9280"] = Down
    result = cli.run("engine", "move", "--to", "spare", "--to-url",
                     "http://down.example.com:9280")
    one_error(result, 1, "new engine", "does not answer", "http://down.example.com:9280")
    assert engines.at("http://down.example.com:9280").list_indexes() == []


# --------------------------------------------------------------------------- engine compact


def chunk_cli(tmp_path, batches=5):
    """`(cli, engine)`: a command runner on Trailgrep's own engine in its data directory,
    with the index `main` in one small segment for each batch of six events."""
    opened = {}

    def factory(url):
        if url not in opened:
            opened[url] = trailgrep.engine.open_engine("chunk", url, scan_workers=0,
                                                       search_nodes=())
        return opened[url]

    cli = Cli(tmp_path, engine_factory=factory)
    engine = factory(os.path.join(cli.data_dir, "chunks"))
    engine.create_index("main", profile="lean")
    for batch in range(batches):
        engine.ingest("main", [dict(event, msg="%s batch %d" % (event["msg"], batch))
                               for event in events()])
    return cli, engine


def test_show_says_what_reads_the_chunks_of_the_built_in_engine(tmp_path, monkeypatch):
    """`chunk reader` is a row of the built-in engine alone: `TRAILGREP_CHUNK_NATIVE`
    chooses between its Python reader and the library written in Rust."""
    from trailgrep.engine.chunk import native
    monkeypatch.setenv(native.MODE_VARIABLE, "off")
    cli, _ = chunk_cli(tmp_path / "off", batches=1)
    lines = [line.split() for line in cli.ok("engine", "show").out.splitlines()]
    assert ["chunk", "reader", "Python"] in lines and ["provider", "chunk"] in lines
    assert cli.ok("engine", "show", "--json").json()["chunk_reader"] == "python"
    try:
        native.library_path()
    except native.NativeError:
        return                              # the library is not built on this machine
    monkeypatch.setenv(native.MODE_VARIABLE, "require")
    cli, _ = chunk_cli(tmp_path / "require", batches=1)
    rows = [line.split(None, 2) for line in cli.ok("engine", "show").out.splitlines()]
    assert ["chunk", "reader", "native (the library written in Rust)"] in rows
    assert cli.ok("engine", "show", "--json").json()["chunk_reader"] == "native"


def test_show_says_what_writes_the_chunks_of_the_built_in_engine(tmp_path, monkeypatch):
    """`chunk writer` is the row after it: the library writes chunks where it reads
    them, unless `TRAILGREP_CHUNK_NATIVE_WRITE` is `off`."""
    from trailgrep.engine.chunk import native
    monkeypatch.delenv(native.WRITE_VARIABLE, raising=False)
    monkeypatch.setenv(native.MODE_VARIABLE, "off")
    cli, _ = chunk_cli(tmp_path / "off", batches=1)
    lines = cli.ok("engine", "show").out.splitlines()
    rows = [line.split() for line in lines]
    assert ["chunk", "writer", "Python"] in rows
    reader, writer = ["chunk", "reader", "Python"], ["chunk", "writer", "Python"]
    assert rows.index(writer) == rows.index(reader) + 1
    assert cli.ok("engine", "show", "--json").json()["chunk_writer"] == "python"
    try:
        native.library_path()
    except native.NativeError:
        return                              # the library is not built on this machine
    if not native.can_write():
        return                              # built before it had a writer
    monkeypatch.setenv(native.MODE_VARIABLE, "require")
    cli, _ = chunk_cli(tmp_path / "require", batches=1)
    rows = [line.split(None, 2) for line in cli.ok("engine", "show").out.splitlines()]
    assert ["chunk", "writer", "native (the library written in Rust)"] in rows
    assert cli.ok("engine", "show", "--json").json()["chunk_writer"] == "native"
    monkeypatch.setenv(native.WRITE_VARIABLE, "off")
    cli, _ = chunk_cli(tmp_path / "reads", batches=1)
    rows = [line.split(None, 2) for line in cli.ok("engine", "show").out.splitlines()]
    assert ["chunk", "reader", "native (the library written in Rust)"] in rows
    assert ["chunk", "writer", "Python"] in rows
    found = cli.ok("engine", "show", "--json").json()
    assert (found["chunk_reader"], found["chunk_writer"]) == ("native", "python")


def test_compact_merges_the_segments_of_the_built_in_engine(tmp_path):
    cli, engine = chunk_cli(tmp_path)
    engine.create_index("audit", profile="full")
    engine.ingest("audit", events()[:2])
    before = engine.storage("main")
    assert (before["segments"], before["events"]) == (5, 30)

    result = cli.ok("engine", "compact")
    lines = [line.split() for line in result.out.splitlines()]
    assert lines[0] == ["INDEX", "EVENTS", "MERGES", "SEGMENTS", "BEFORE", "SEGMENTS",
                        "BYTES", "BEFORE", "BYTES", "RESULT"]
    after = engine.storage("main")
    assert (after["segments"], after["events"]) == (1, 30)
    assert ["main", "30", "1", "5", "1", str(before["total"]), str(after["total"]),
            "done"] in lines
    assert [line[:5] for line in lines if line[0] == "audit"] == [["audit", "2", "0", "1", "1"]]
    found = engine.search(["main"], {"query": {"match_all": {}}, "size": 0,
                                     "track_total_hits": True})
    assert found["hits"]["total"]["value"] == 30

    # Again there is nothing to merge, and as JSON it says the same.
    shown = cli.ok("engine", "compact", "--json").json()
    assert shown["provider"] == "chunk"
    assert shown["url"] == os.path.join(cli.data_dir, "chunks")
    assert shown["indexes"] == [
        {"index": "audit", "merges": 0, "events_before": 2, "events": 2,
         "segments_before": 1, "segments": 1,
         "bytes_before": engine.storage("audit")["total"],
         "bytes": engine.storage("audit")["total"]},
        {"index": "main", "merges": 0, "events_before": 30, "events": 30,
         "segments_before": 1, "segments": 1, "bytes_before": after["total"],
         "bytes": after["total"]}]


def test_compact_takes_the_indexes_that_are_named(tmp_path):
    cli, engine = chunk_cli(tmp_path, batches=3)
    engine.create_index("audit", profile="full")
    for _ in range(2):
        engine.ingest("audit", events()[:2])
    shown = cli.ok("engine", "compact", "--index", "audit", "--json").json()
    assert [row["index"] for row in shown["indexes"]] == ["audit"]
    assert (engine.storage("audit")["segments"], engine.storage("main")["segments"]) == (1, 3)
    one_error(cli.run("engine", "compact", "--index", "main,nowhere"), 2,
              "--index: no such index: nowhere.")
    assert engine.storage("main")["segments"] == 3, "nothing was merged"
    empty = Cli(tmp_path / "empty", engine_factory=lambda url: trailgrep.engine.open_engine(
        "chunk", url, scan_workers=0, search_nodes=()))
    assert empty.ok("engine", "compact").out.strip() == "No index to merge."


def test_repair_goes_on_without_a_segment_that_is_lost(tmp_path, monkeypatch):
    from trailgrep.engine.chunk import store
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)   # each segment is recorded at once
    cli, engine = chunk_cli(tmp_path, batches=3)
    count = {"query": {"match_all": {}}, "size": 0, "track_total_hits": True}
    assert engine.search(["main"], count)["hits"]["total"]["value"] == 18

    # Nothing is lost: nothing is changed.
    lines = [line.split(None, 3) for line in cli.ok("engine", "repair", "--index",
                                                    "main").out.splitlines()]
    assert lines == [["INDEX", "LOST", "SEGMENTS", "WITHOUT RECEIPT  RESULT"],
                     ["main", "0", "0", "nothing was lost"]]

    folder = os.path.join(cli.data_dir, "chunks", "trailgrep-main")
    lost = sorted(name for name in os.listdir(folder) if name.endswith(".tgs"))[0]
    os.unlink(os.path.join(folder, lost))
    with pytest.raises(trailgrep.engine.EngineError) as damaged:
        engine.search(["main"], count)
    assert "trailgrep engine repair --index main" in str(damaged.value)

    shown = cli.ok("engine", "repair", "--index", "main", "--json").json()
    assert shown["provider"] == "chunk"
    assert shown["indexes"] == [{"index": "main", "lost_segments": [lost[:-len(".tgs")]],
                                 "record_rewritten": True, "unacknowledged": [],
                                 "unacknowledged_action": None}]
    assert engine.search(["main"], count)["hits"]["total"]["value"] == 12
    again = cli.ok("engine", "repair", "--index", "main")
    assert "nothing was lost" in again.out and "gave up" not in again.out

    # The record itself is gone: the index is not searched, and repair does not guess
    # which merges and deletions were completed. It stops and says how to go on.
    for name in os.listdir(folder):
        if name.startswith("commit."):
            os.unlink(os.path.join(folder, name))
    with pytest.raises(trailgrep.engine.EngineError) as damaged:
        engine.search(["main"], count)
    assert "its commit record is not stored" in str(damaged.value)
    refused = cli.run("engine", "repair", "--index", "main")
    assert refused.code == 1
    assert "trailgrep engine repair --index main --without-record" in refused.out + refused.err
    assert "Could not repair: main. Nothing was changed in it." in refused.err
    assert not [name for name in os.listdir(folder) if name.startswith("commit.")]
    with pytest.raises(trailgrep.engine.EngineError):
        engine.search(["main"], count)
    # Told to, it writes a record of the segments that are stored.
    result = cli.ok("engine", "repair", "--index", "main", "--without-record")
    assert "wrote its commit record again" in result.out
    assert engine.search(["main"], count)["hits"]["total"]["value"] == 12


def test_repair_finds_segments_without_a_receipt_and_does_what_it_is_told(tmp_path,
                                                                          monkeypatch):
    """A segment of new events whose receipt is lost is not part of the index, and
    nothing else says so. `repair` counts it and says how to go on; `--unacknowledged`
    takes it in or removes it."""
    from trailgrep.engine.chunk import store
    monkeypatch.setattr(store, "UNACKED_AFTER", 0.0)    # no wait for a writer to finish
    monkeypatch.setattr(store, "SEAL_SECONDS", 60)      # as in a bucket: receipts stay
    count = {"query": {"match_all": {}}, "size": 0, "track_total_hits": True}

    def lose(tmp):
        cli, engine = chunk_cli(tmp, batches=2)
        folder = os.path.join(cli.data_dir, "chunks", "trailgrep-main")
        receipts = sorted(name for name in os.listdir(folder) if name.startswith("added."))
        assert len(receipts) == 2, "each batch is one segment with its receipt"
        os.unlink(os.path.join(folder, receipts[0]))
        assert engine.search(["main"], count)["hits"]["total"]["value"] == 6
        return cli, engine

    cli, engine = lose(tmp_path / "adopt")
    found = cli.ok("engine", "repair", "--index", "main")
    lines = [line.split(None, 3) for line in found.out.splitlines()[:2]]
    assert lines == [["INDEX", "LOST", "SEGMENTS", "WITHOUT RECEIPT  RESULT"],
                     ["main", "0", "1", "nothing was lost"]]
    assert ("main: 1 segment of new events (6 events) stored without a receipt, and not "
            "part of the index. Take them in with --unacknowledged adopt, or remove "
            "them with --unacknowledged drop") in found.out
    assert engine.search(["main"], count)["hits"]["total"]["value"] == 6, "only counted"
    shown = cli.ok("engine", "repair", "--index", "main", "--unacknowledged", "adopt",
                   "--json").json()
    (row,) = shown["indexes"]
    assert row["unacknowledged_action"] == "adopt" and row["record_rewritten"] is True
    assert [item["events"] for item in row["unacknowledged"]] == [6]
    assert engine.search(["main"], count)["hits"]["total"]["value"] == 12
    again = cli.ok("engine", "repair", "--index", "main", "--json").json()
    assert again["indexes"][0]["unacknowledged"] == []

    cli, engine = lose(tmp_path / "drop")
    gone = cli.ok("engine", "repair", "--index", "main", "--unacknowledged", "drop")
    assert "main: removed 1 segment of new events (6 events) that had no receipt" in gone.out
    assert engine.search(["main"], count)["hits"]["total"]["value"] == 6
    folder = os.path.join(cli.data_dir, "chunks", "trailgrep-main")
    assert len([name for name in os.listdir(folder) if name.endswith(".tgs")]) == 1
    assert cli.run("engine", "repair", "--index", "main", "--unacknowledged",
                   "keep").code == 2


def test_repair_names_what_it_gave_up_and_wants_an_index(tmp_path, monkeypatch):
    from trailgrep.engine.chunk import store
    monkeypatch.setattr(store, "SEAL_SECONDS", 0)
    cli, engine = chunk_cli(tmp_path, batches=2)
    folder = os.path.join(cli.data_dir, "chunks", "trailgrep-main")
    lost = sorted(name for name in os.listdir(folder) if name.endswith(".tgs"))[0]
    os.unlink(os.path.join(folder, lost))
    result = cli.ok("engine", "repair", "--index", "main")
    assert "goes on without them" in result.out
    assert "main: gave up the segment %s" % lost[:-len(".tgs")] in result.out

    assert cli.run("engine", "repair").code == 2, "which index is never guessed"
    one_error(cli.run("engine", "repair", "--index", "nowhere"), 2,
              "--index: no such index: nowhere.")
    fake = Cli(tmp_path / "fake")         # a fake engine: like Quickwit, no `repair`
    one_error(fake.run("--engine", "quickwit", "engine", "repair", "--index", "main"), 2,
              "`trailgrep engine repair` is for the built-in engine (chunk)",
              "The engine in use is quickwit.")
    remote = cli.run("engine", "repair", "--index", "main", "--api-url",
                     "http://127.0.0.1:8280")
    one_error(remote, 2, "talks to the search engine itself, not to a server")


def test_compact_is_for_the_engine_that_keeps_its_own_segments(tmp_path):
    cli = Cli(tmp_path)         # a fake engine: like Quickwit, no `compact`
    result = cli.run("--engine", "quickwit", "engine", "compact")
    one_error(result, 2, "`trailgrep engine compact` is for the built-in engine (chunk)",
              "The engine in use is quickwit, which merges by itself.")
    remote = cli.run("engine", "compact", "--api-url", "http://127.0.0.1:8280")
    one_error(remote, 2, "talks to the search engine itself, not to a server")


def test_verify_reads_exact_live_events_and_fails_on_an_absent_segment(tmp_path):
    cli, _ = chunk_cli(tmp_path, batches=2)
    report = cli.ok("engine", "verify", "--index", "main", "--deep", "--json").json()
    assert report["ok"] and report["deep"]
    row, = report["indexes"]
    assert row["events"] == 12 and row["bytes"] > 0 and row["unresolved"] == 0
    folder = Path(cli.data_dir) / "chunks" / "trailgrep-main"
    next(folder.glob("*.tgs")).unlink()
    result = cli.run("engine", "verify", "--index", "main", "--deep", "--json")
    assert result.code == 1 and not result.json()["ok"]
    assert str(folder) not in result.out


def test_verify_checks_deep_corruption_and_fails_with_safe_diagnostic(tmp_path):
    cli, engine = chunk_cli(tmp_path, batches=1)
    segment = engine._folder("main").live()[0]
    offset = segment.chunks[0].offset
    path = next(tmp_path.rglob("*.tgs"))
    data = bytearray(path.read_bytes())
    data[offset + 10] ^= 1
    path.write_bytes(data)
    try:
        assert cli.ok("engine", "verify", "--json").json()["ok"]
        result = cli.run("engine", "verify", "--deep", "--json")
        assert result.code == 1 and not result.json()["ok"]
        assert result.json()["indexes"][0]["diagnostic"]
    finally:
        engine.close()


def test_verify_reports_missing_publication_receipt(tmp_path, monkeypatch):
    from trailgrep.engine.chunk import store
    monkeypatch.setattr(store, "SEAL_SECONDS", 600)
    cli, engine = chunk_cli(tmp_path, batches=1)
    try:
        folder = engine._folder("main")
        receipt, = folder.survey().receipts.values()
        (Path(folder.path) / receipt).unlink()
        result = cli.run("engine", "verify", "--json")
        assert result.code == 1
        row, = result.json()["indexes"]
        assert row["unresolved"] == 1 and not row["ok"]
    finally:
        engine.close()


@pytest.mark.parametrize("error, diagnostic", [
    (PermissionError, "access denied"),
    (FileNotFoundError, "Missing index data"),
    (OSError, "Storage read failed"),
    (trailgrep.engine.EngineError, "Index verification failed"),
])
def test_verify_accepts_empty_inventory_and_never_prints_storage_urls(
        tmp_path, monkeypatch, error, diagnostic):
    cli, engine = chunk_cli(tmp_path, batches=0)
    try:
        def fail(*args, **kwargs):
            raise error("https://user:never-print-this@bucket.example/secret-object")

        monkeypatch.setattr(engine, "verify_index", fail)
        for flags in ((), ("--json",)):
            result = cli.run("engine", "verify", *flags)
            assert result.code == 1 and diagnostic in result.out
            assert "never-print-this" not in result.out + result.err
            assert "secret-object" not in result.out + result.err
        monkeypatch.setattr(engine, "list_indexes", lambda: [])
        assert cli.ok("engine", "verify", "--json").json() == {
            "ok": True, "indexes": [], "deep": False}
    finally:
        engine.close()
