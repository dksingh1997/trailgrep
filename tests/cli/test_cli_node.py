"""`trailgrep node search`, `node ingest` and `node status`."""

import json
import os
import sys

import pytest

from trailgrep.cli.context import _default_engine
from trailgrep.cluster import searchnode
from trailgrep.engine import open_engine

from cli_testlib import Cli, one_error

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "ingest"))
from test_ingest_support import cloudtrail_file, sample_event  # noqa: E402

KEY = "a-key-for-these-tests-only"


def fill(tmp_path, objects=6, per_object=20, start=0):
    folder = tmp_path / "logs"
    for number in range(start, start + objects):
        path = folder / ("2026/12/%02d" % (number % 3)) / ("file-%03d.json.gz" % number)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(cloudtrail_file([sample_event(number * per_object + offset)
                                          for offset in range(per_object)]))
    return str(folder), objects * per_object


def real(tmp_path):
    """A command line on the chunk engine in the data directory, not a stand-in."""
    cli = Cli(tmp_path, engine_factory=_default_engine)
    # One process, where a node would start one for each processor of this machine.
    cli.env.update({"TRAILGREP_ENGINE": "chunk", "TRAILGREP_CHUNK_SCAN_WORKERS": "0",
                    "TRAILGREP_INGEST_WORKERS": "1"})
    return cli


def count(cli, index="trail"):
    engine = open_engine("chunk", os.path.join(cli.data_dir, "chunks"), scan_workers=0,
                         search_nodes=())
    found = engine.search([index], {"query": {"match_all": {}}, "size": 0,
                                    "track_total_hits": True})
    return found["hits"]["total"]["value"]


INGEST = ("--source", "aws:cloudtrail", "--index", "trail", "--all-files")


# --------------------------------------------------------------------------- node ingest


def test_a_node_ingests_a_folder_and_says_what_it_did(tmp_path):
    folder, events = fill(tmp_path)
    cli = real(tmp_path)
    result = cli.ok("node", "ingest", folder, *INGEST)
    assert "Ingested 6 files, %d events" % events in result.out
    assert "into trail in " in result.out and "with 1 process." in result.out
    assert count(cli) == events
    again = cli.ok("node", "ingest", folder, *INGEST)
    assert "Nothing was ingested by this node" in again.out
    assert count(cli) == events


def test_the_report_as_json_and_the_job_it_names(tmp_path):
    folder, events = fill(tmp_path)
    cli = real(tmp_path)
    report = cli.ok("node", "ingest", folder, *INGEST, "--json", "--partitions", "4",
                    "--batch-events", "50").json()
    assert (report["objects"], report["events"], report["failed"]) == (6, events, 0)
    assert report["ok"] is True and report["workers"] == 1 and report["index"] == "trail"
    assert report["job"].startswith("trail-") and report["path"].startswith("file:///")
    job = os.path.join(cli.data_dir, "chunks", "_ingest", report["job"], "job.json")
    with open(job, encoding="utf-8") as handle:
        assert json.load(handle)["partitions"] == 4


def test_two_nodes_of_one_job_under_a_name(tmp_path):
    folder, events = fill(tmp_path)
    cli = real(tmp_path)
    first = cli.ok("node", "ingest", folder, *INGEST, "--job", "nightly", "--json").json()
    more, added = fill(tmp_path, objects=3, start=6)
    second = cli.ok("node", "ingest", folder, *INGEST, "--job", "nightly", "--json").json()
    assert (first["objects"], second["objects"]) == (6, 3)
    assert first["job"] == second["job"] == "nightly"
    assert count(cli) == events + added
    # The same job with other settings is refused, and says how to go on.
    result = cli.run("node", "ingest", folder, *INGEST, "--job", "nightly",
                     "--partitions", "8")
    one_error(result, 1, "another partitions", "--job")


NAMES = ("--source", "aws:cloudtrail", "--index", "trail")


def test_files_with_other_names_are_left_alone_and_said(tmp_path):
    """A node says which files it leaves alone because of their names: it was silent,
    and a node that keeps running looked as if it had nothing to do."""
    folder, events = fill(tmp_path)
    cli = real(tmp_path)
    result = cli.ok("node", "ingest", folder, *NAMES)
    assert ("Nothing was ingested: none of the 6 files under file://" in result.out
            and "Pass --all-files to ingest them anyway." in result.out)
    notes = [line for line in result.err.splitlines() if line.startswith("note: ")]
    assert len(notes) == 1, result
    assert "6 of the 6 files under file://" in notes[0] and "--all-files" in notes[0]
    assert "aws:cloudtrail" in notes[0]
    report = cli.ok("node", "ingest", folder, *NAMES, "--json").json()
    assert (report["files_seen"], report["files_matching"], report["objects"]) == (6, 0, 0)
    assert count(cli) == 0


def test_some_files_with_other_names_and_some_with_the_right_ones(tmp_path):
    folder, _ = fill(tmp_path, objects=2)
    named = os.path.join(folder, "AWSLogs/123456789012/CloudTrail/us-east-1/2026/12/01")
    os.makedirs(named)
    for number in range(3):
        name = "123456789012_CloudTrail_us-east-1_20261201T000%dZ_abcdEFGH0123.json.gz" % number
        with open(os.path.join(named, name), "wb") as handle:
            handle.write(cloudtrail_file([sample_event(900 + number * 10 + offset)
                                          for offset in range(10)]))
    cli = real(tmp_path)
    result = cli.ok("node", "ingest", folder, *NAMES)
    assert "Ingested 3 files, 30 events" in result.out
    assert "2 files under file://" in result.out and "were left alone" in result.out
    assert "note: 2 of the 5 files under" in result.err
    assert count(cli) == 30
    report = cli.ok("node", "ingest", folder, *NAMES, "--json").json()
    assert (report["files_seen"], report["files_matching"]) == (5, 3)
    # The same job goes on with every name: the two other files, and nothing twice.
    rest = cli.ok("node", "ingest", folder, *NAMES, "--all-files", "--json").json()
    assert (rest["objects"], rest["files_seen"], rest["files_matching"]) == (2, 5, 5)
    assert rest["job"] == report["job"] and count(cli) == 30 + 40


def test_every_file_is_taken_when_the_environment_says_so(tmp_path):
    folder, events = fill(tmp_path)
    cli = real(tmp_path)
    cli.env["TRAILGREP_INGEST_ALL_FILES"] = "1"
    result = cli.ok("node", "ingest", folder, *NAMES)
    assert "Ingested 6 files, %d events" % events in result.out
    assert "note: " not in result.err, "nothing is left alone"
    assert count(cli) == events
    for value in ("0", "no", ""):
        cli.env["TRAILGREP_INGEST_ALL_FILES"] = value
        other = cli.ok("node", "ingest", folder, *NAMES)
        assert "none of the 6 files" in other.out
    cli.env["TRAILGREP_INGEST_ALL_FILES"] = "perhaps"
    one_error(cli.run("node", "ingest", folder, *NAMES), 2, "TRAILGREP_INGEST_ALL_FILES",
              "1 or 0")


def test_an_ingest_node_has_a_process_for_each_processor_unless_told(tmp_path, monkeypatch):
    from trailgrep.cli.commands import node as commands

    for processors, workers in ((3, 3), (500, 64), (None, 1), (1, 1)):
        monkeypatch.setattr(os, "cpu_count", lambda found=processors: found)
        assert commands.default_workers() == workers
    monkeypatch.setattr(os, "cpu_count", lambda: 2)
    folder, events = fill(tmp_path, objects=4)
    cli = real(tmp_path)
    del cli.env["TRAILGREP_INGEST_WORKERS"]
    report = cli.ok("node", "ingest", folder, *INGEST, "--json").json()
    assert (report["workers"], report["events"]) == (2, events)
    # The variable says otherwise, and the option says otherwise than the variable.
    _, added = fill(tmp_path, objects=2, start=4)
    report = cli.ok("node", "ingest", folder, *INGEST, "--json",
                    env={"TRAILGREP_INGEST_WORKERS": "1"}).json()
    assert (report["workers"], report["events"]) == (1, added)
    _, added = fill(tmp_path, objects=4, start=6)
    report = cli.ok("node", "ingest", folder, *INGEST, "--json", "--workers", "2",
                    env={"TRAILGREP_INGEST_WORKERS": "1"}).json()
    assert (report["workers"], report["events"]) == (2, added)
    assert count(cli) == events + added + added // 2
    for text in ("many", "-1", "1.5"):
        one_error(cli.run("node", "ingest", folder, *INGEST,
                          env={"TRAILGREP_INGEST_WORKERS": text}), 2,
                  "TRAILGREP_INGEST_WORKERS")


def test_a_node_with_worker_processes_from_the_command_line(tmp_path):
    folder, events = fill(tmp_path, objects=12)
    cli = real(tmp_path)
    report = cli.ok("node", "ingest", folder, *INGEST, "--workers", "2", "--json").json()
    assert (report["workers"], report["objects"], report["events"]) == (2, 12, events)
    assert count(cli) == events


def test_status_says_where_a_job_stands(tmp_path):
    folder, events = fill(tmp_path)
    cli = real(tmp_path)
    before = cli.ok("node", "status", folder, *INGEST, "--json").json()
    assert (before["objects"], before["done"], before["left"]) == (6, 0, 6)
    cli.ok("node", "ingest", folder, *INGEST, "--partitions", "4")
    fill(tmp_path, objects=2, start=6)
    status = cli.ok("node", "status", folder, *INGEST, "--json").json()
    assert (status["objects"], status["done"], status["left"]) == (8, 6, 2)
    assert status["events"] == events and status["partitions"] == 4, \
        "the parts are those the job was started with"
    assert status["held"] == 0 and status["holders"] == []
    text = cli.ok("node", "status", folder, *INGEST).out
    assert "files" in text and "left" in text and "nobody" in text


def test_an_engine_without_files_needs_state(tmp_path):
    folder, events = fill(tmp_path)
    cli = Cli(tmp_path)         # the in-memory engine
    one_error(cli.run("node", "ingest", folder, *INGEST), 1, "--state")
    state = str(tmp_path / "state")
    report = cli.ok("node", "ingest", folder, *INGEST, "--state", state, "--json").json()
    assert report["events"] == events
    assert os.path.isfile(os.path.join(state, "ingest", report["job"], "job.json"))
    status = cli.ok("node", "status", folder, *INGEST, "--state", state, "--json").json()
    assert (status["done"], status["left"]) == (6, 0)


def test_a_file_that_cannot_be_read_is_an_exit_status(tmp_path):
    folder, events = fill(tmp_path, objects=2)
    whole = cloudtrail_file([sample_event(number) for number in range(500, 560)])
    with open(os.path.join(folder, "cut.json.gz"), "wb") as handle:
        handle.write(whole[:len(whole) // 2])
    cli = real(tmp_path)
    result = cli.run("node", "ingest", folder, *INGEST)
    one_error(result, 1, "could not be read to the end")
    assert "Ingested 2 files" in result.out


@pytest.mark.parametrize("words, said", [
    (("--source", "no:such", "--index", "trail"), "no such source type"),
    (INGEST + ("--job", "Not A Name"), "--job"),
    (INGEST + ("--partitions", "0"), "--partitions"),
    (INGEST + ("--partitions", "5000"), "--partitions"),
    (INGEST + ("--workers", "0"), "--workers"),
    (INGEST + ("--batch-events", "0"), "--batch-events"),
    (INGEST + ("--batch-bytes", "0"), "--batch-bytes"),
    (INGEST + ("--lease-seconds", "1"), "--lease-seconds"),
    (INGEST + ("--interval", "0"), "--interval"),
])
def test_what_a_node_cannot_be_started_with(tmp_path, words, said):
    folder, _ = fill(tmp_path, objects=1)
    one_error(real(tmp_path).run("node", "ingest", folder, *words), 2, said)


def test_the_path_of_a_job_is_a_folder_or_a_url(tmp_path):
    folder, _ = fill(tmp_path, objects=1)
    cli = real(tmp_path)
    one_error(cli.run("node", "ingest", str(tmp_path / "nowhere"), *INGEST), 2,
              "No such folder")
    one_error(cli.run("node", "ingest", os.path.join(folder, "2026/12/00/file-000.json.gz"),
                      *INGEST), 2, "No such folder")
    for command in ("ingest", "status", "search"):
        words = [folder] + list(INGEST) if command != "search" else []
        one_error(cli.run("--api-url", "http://127.0.0.1:9", "node", command, *words), 2,
                  "without --api-url")


# --------------------------------------------------------------------------- node search


def test_a_search_node_needs_the_key_and_the_chunk_engine(tmp_path):
    cli = real(tmp_path)
    one_error(cli.run("node", "search"), 2, "TRAILGREP_CLUSTER_KEY")
    one_error(cli.run("node", "search", env={"TRAILGREP_CLUSTER_KEY": "short"}), 2,
              "at least 16")
    keyed = {"TRAILGREP_CLUSTER_KEY": KEY}
    one_error(cli.run("node", "search", "--engine", "quickwit", env=keyed), 2, "chunk engine")
    one_error(Cli(tmp_path).run("node", "search", env=keyed), 2, "chunk engine")
    for listen in ("8291", "host:port", "host:70000", ":8291"):
        one_error(cli.run("node", "search", "--listen", listen, env=keyed), 2, "--listen")
    one_error(cli.run("node", "search", "--workers", "100", env=keyed), 2, "--workers")


def test_a_search_node_is_started_with_what_the_command_line_says(tmp_path, monkeypatch):
    started = []

    class Listening(object):
        scheme = "http"
        server_address = ("0.0.0.0", 8291)

    def serve(node, host, port, ready):
        started.append((node, host, port))
        ready(Listening())

    monkeypatch.setattr(searchnode, "serve", serve)
    cli = real(tmp_path)
    keyed = {"TRAILGREP_CLUSTER_KEY": KEY}
    out = cli.ok("node", "search", "--listen", "0.0.0.0:8291", "--workers", "3", env=keyed).out
    node, host, port = started[0]
    assert (host, port, node.workers, node.key) == ("0.0.0.0", 8291, 3, KEY.encode())
    assert node.engine.root == os.path.join(cli.data_dir, "chunks")
    assert node.engine.search_nodes == []
    assert out.startswith("Search node on http://0.0.0.0:8291: 3 worker processes, reading ")
    node.close()
    # The engine address of the command line, and the nodes of the environment are not
    # asked by a node.
    keyed["TRAILGREP_CHUNK_SEARCH_NODES"] = "http://127.0.0.1:9"
    said = cli.ok("node", "search", "--engine-url", str(tmp_path / "elsewhere"), "--json",
                  env=keyed).json()
    node, host, port = started[1]
    assert (host, port) == ("127.0.0.1", 8291) and node.engine.search_nodes == []
    assert said == {"listening": "http://127.0.0.1:8291", "workers": 1,
                    "reads": str(tmp_path / "elsewhere")}
    node.close()
    # Not told a number, a node has a worker process for each processor.
    monkeypatch.setattr(os, "cpu_count", lambda: 5)
    del cli.env["TRAILGREP_CHUNK_SCAN_WORKERS"]
    said = cli.ok("node", "search", "--json", env=keyed).json()
    assert said["workers"] == 5 and started[2][0].workers == 5
    started[2][0].close()
    keyed["TRAILGREP_CHUNK_SCAN_WORKERS"] = "2"
    assert cli.ok("node", "search", "--json", env=keyed).json()["workers"] == 2
    started[3][0].close()
    assert cli.ok("node", "search", "--json", "--workers", "4", env=keyed).json()["workers"] == 4
    started[4][0].close()
    Listening.scheme = "https"
    assert cli.ok("node", "search", "--json", env=keyed).json()["listening"] == "https://127.0.0.1:8291"
    started[5][0].close()
    keyed["TRAILGREP_CHUNK_SCAN_WORKERS"] = "a few"
    one_error(cli.run("node", "search", env=keyed), 2, "TRAILGREP_CHUNK_SCAN_WORKERS")


def test_incomplete_node_tls_closes_the_reader_and_reports_configuration(tmp_path, monkeypatch):
    closed = []
    close = searchnode.SearchNode.close

    def remember(node):
        closed.append(node)
        close(node)

    monkeypatch.setattr(searchnode.SearchNode, "close", remember)
    monkeypatch.setenv("TRAILGREP_CLUSTER_REQUIRE_TLS", "1")
    monkeypatch.delenv("TRAILGREP_CLUSTER_TLS_CERT", raising=False)
    monkeypatch.delenv("TRAILGREP_CLUSTER_TLS_KEY", raising=False)
    result = real(tmp_path).run("node", "search", env={"TRAILGREP_CLUSTER_KEY": KEY})
    one_error(result, 2, "TRAILGREP_CLUSTER_TLS_CERT")
    assert len(closed) == 1


def test_a_port_that_is_taken_is_said(tmp_path, monkeypatch):
    def serve(node, host, port, ready):
        raise OSError(48, "Address already in use")

    monkeypatch.setattr(searchnode, "serve", serve)
    result = real(tmp_path).run("node", "search", env={"TRAILGREP_CLUSTER_KEY": KEY})
    one_error(result, 1, "cannot listen on 127.0.0.1:8291", "Address already in use")


def test_a_node_says_when_it_started_a_worker_again():
    from trailgrep.cli.commands import node

    summary = {"objects": 3, "events": 60, "raw_bytes": 4096, "index": "trail", "seconds": 1.5,
               "workers": 2, "job": "trail-job", "path": "/logs", "files_seen": 3,
               "files_matching": 3}
    assert "started again" not in node._ingest_text(dict(summary, restarted=0))
    once = node._ingest_text(dict(summary, restarted=1))
    assert "A worker process of this node ended on its own once and was started again" in once
    assert "ended on its own 3 times" in node._ingest_text(dict(summary, restarted=3))


def test_ingest_node_reports_a_source_without_its_private_url_options(tmp_path):
    from pathlib import Path
    folder, events = fill(tmp_path)
    path = Path(folder).as_uri()
    cli = real(tmp_path)
    result = cli.ok("node", "ingest", path + "?sig=private-sas-value#private-fragment",
                    *INGEST, "--json")
    assert "private-" not in result.out and "private-" not in result.err
    assert result.json()["events"] == events and result.json()["path"] == path
    repeated = cli.ok("node", "ingest", path + "?sig=another-value", *INGEST, "--json")
    assert repeated.json()["events"] == 0
    assert repeated.json()["job"] == result.json()["job"]
