"""`trailgrep node ingest` and `node status` with a file the store fails on.

The whole way through the command line, with a failure a folder can have: a file the
node may not read. Before 30 December 2026 three such reads marked the file as failed
for good, and no later run read it.
"""

import os

import pytest

from cli_testlib import one_error
from test_cli_node import INGEST, count, fill, real


def status_of(cli, folder):
    found = cli.ok("node", "status", folder, *INGEST, "--json").json()
    return found["done"], found["failed"], found["retrying"], found["left"]


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0,
                    reason="needs a file this user may not read")
def test_a_file_that_could_not_be_opened_is_read_by_the_next_run(tmp_path):
    folder, events = fill(tmp_path, objects=3)
    locked = os.path.join(folder, "2026", "12", "00", "file-000.json.gz")
    os.chmod(locked, 0)
    cli = real(tmp_path)
    try:
        result = cli.run("node", "ingest", folder, *INGEST)
        one_error(result, 1, "could not be read to the end")
        assert "Ingested 2 files" in result.out
        assert status_of(cli, folder) == (2, 1, 1, 1), "failed, and still to be read"
        rows = [line.split() for line in cli.ok("node", "status", folder, *INGEST).out.splitlines()]
        assert ["failed", "1"] in rows and ["to", "retry", "1"] in rows and ["left", "1"] in rows
    finally:
        os.chmod(locked, 0o644)
    # The store answers again: the next run reads it, with nothing forgotten.
    result = cli.ok("node", "ingest", folder, *INGEST)
    assert "Ingested 1 file," in result.out
    assert status_of(cli, folder) == (3, 0, 0, 0)
    assert count(cli) == events


@pytest.mark.parametrize("name, text", [
    ("TRAILGREP_INGEST_OBJECT_RETRY_SECONDS", "soon"),
    ("TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS", "0"),
    ("TRAILGREP_INGEST_WORKER_RESTART_WINDOW_SECONDS", "an hour")])
def test_a_wait_that_is_no_number_is_said_before_anything_is_ingested(
        tmp_path, monkeypatch, name, text):
    folder, _ = fill(tmp_path, objects=1)
    cli = real(tmp_path)
    monkeypatch.setenv(name, text)
    one_error(cli.run("node", "ingest", folder, *INGEST), 2, name)
    monkeypatch.delenv(name)
    assert status_of(cli, folder) == (0, 0, 0, 1)
