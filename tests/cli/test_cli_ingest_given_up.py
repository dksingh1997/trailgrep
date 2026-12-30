"""`trailgrep ingest` and a file it could not read.

A file that could not be opened (a permission that is missing, a mount that is away)
is tried again by every run, however often that happened. A file that failed three
times for what it holds is given up: the command says so by name and ends with status
1 for as long as that is so, and never says that the file was ingested. It is read
again when it changes, or with `--retry-failed`.
"""

import gzip
import json
import os
import sqlite3

import pytest

from cli_testlib import NOW, Cli

INGEST = ("--source", "custom:json", "--index", "app-logs", "--all-files")
THREE = ["203.0.113.10", "203.0.113.20", "203.0.113.30"]
LINES = "".join(
    json.dumps({"timestamp": "2026-12-24T09:%02d:00Z" % minute, "msg": "sign-in",
                "user": "alice@example.com", "src_ip": "203.0.113.%d" % minute}) + "\n"
    for minute in (10, 20, 30))

no_root = pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                             reason="root reads a file whatever its mode")


def app_logs(cli):
    path = cli.write("logs/app.jsonl", LINES)
    os.utime(path, (NOW - 1800, NOW - 1800))
    return str(cli.root / "logs"), path


def damaged(cli):
    """A folder with one gzip file whose compressed part is zeros, and the bytes of
    the same length that it should have held."""
    good = gzip.compress(LINES.encode("utf-8"), mtime=0)
    path = cli.root / "logs" / "app.jsonl.gz"
    path.parent.mkdir(parents=True)
    path.write_bytes(good[:10] + bytes(len(good) - 10))
    os.utime(str(path), (NOW - 1800, NOW - 1800))
    return str(cli.root / "logs"), path, good


def addresses(cli):
    return sorted(event["src_ip"] for event in cli.engine.events("app-logs"))


def attempts(cli):
    db = sqlite3.connect(os.path.join(cli.data_dir, "ingest.db"))
    try:
        return [row[0] for row in db.execute(
            "SELECT attempts FROM ingest_files WHERE key != '' ORDER BY key")]
    finally:
        db.close()


def runs_without_permission(cli, folder, path, runs):
    os.chmod(path, 0)
    try:
        for _ in range(runs):
            refused = cli.run("ingest", folder, *INGEST)
            assert refused.code == 1 and "Run the command again to retry" in refused.err
            assert "ingested before" not in refused.out
            assert "no file was found" not in refused.out
            assert "given up" not in refused.out + refused.err
    finally:
        os.chmod(path, 0o644)                            # the permission is given back


def given_up(cli, folder):
    """Three runs in which the file fails for what it holds."""
    for _ in range(2):
        failed = cli.run("ingest", folder, *INGEST)
        assert failed.code == 1 and "Run the command again to retry" in failed.err, failed
        assert "given up" not in failed.err
    third = cli.run("ingest", folder, *INGEST)
    assert third.code == 1 and "1 file was given up after 3 failed attempts" in third.err
    assert "app.jsonl.gz" in third.err and "--retry-failed" in third.err
    assert "Run the command again to retry" not in third.err
    assert attempts(cli) == [3] and addresses(cli) == []


@no_root
def test_a_file_that_could_not_be_opened_three_times_is_read_once_it_can_be(tmp_path):
    """Giving the permission back changes neither the size nor the time of the file."""
    cli = Cli(tmp_path)
    folder, path = app_logs(cli)
    runs_without_permission(cli, folder, path, 3)
    fourth = cli.run("ingest", folder, *INGEST)
    assert addresses(cli) == THREE, (
        "the file can be read again and holds 3 events; the command ended with status "
        "%d, said %r, and the index holds %d events"
        % (fourth.code, fourth.out.strip(), len(addresses(cli))))
    assert fourth.code == 0 and "Ingested 1 file, 3 events" in fourth.out
    fifth = cli.ok("ingest", folder, *INGEST)            # ingested once
    assert "were ingested before" in fifth.out and addresses(cli) == THREE


@no_root
def test_a_file_that_cannot_be_opened_is_tried_by_every_run(tmp_path):
    cli = Cli(tmp_path)
    folder, path = app_logs(cli)
    runs_without_permission(cli, folder, path, 7)
    assert attempts(cli) == [0]                          # none of its attempts is used up
    assert "Ingested 1 file, 3 events" in cli.ok("ingest", folder, *INGEST).out
    assert addresses(cli) == THREE


@no_root
def test_control_after_two_such_runs_the_file_is_read(tmp_path):
    cli = Cli(tmp_path)
    folder, path = app_logs(cli)
    runs_without_permission(cli, folder, path, 2)
    third = cli.ok("ingest", folder, *INGEST)
    assert "Ingested 1 file, 3 events" in third.out and addresses(cli) == THREE


def test_a_file_that_was_given_up_is_named_by_every_run_and_never_called_ingested(tmp_path):
    cli = Cli(tmp_path)
    folder, _path, _good = damaged(cli)
    given_up(cli, folder)
    for _ in range(2):                                   # it is not read any more
        later = cli.run("ingest", folder, *INGEST)
        assert later.code == 1, later
        assert "1 file was given up after 3 failed attempts" in later.err
        assert "app.jsonl.gz" in later.err and "is not in the index" in later.err
        assert "1 file was given up" in later.out and "app.jsonl.gz" in later.out
        assert "ingested before" not in later.out and "no file was found" not in later.out
        assert "Run the command again to retry" not in later.err
    answer = cli.run("ingest", folder, *INGEST, "--json")
    assert answer.code == 1
    assert answer.json()["given_up"] == 1 and answer.json()["given_up_files"] == ["app.jsonl.gz"]
    assert answer.json()["objects"] == 0 and answer.json()["events"] == 0
    assert attempts(cli) == [3] and addresses(cli) == []


def test_a_given_up_file_is_read_again_when_it_was_asked_for(tmp_path):
    cli = Cli(tmp_path)
    folder, path, good = damaged(cli)
    given_up(cli, folder)
    again = cli.run("ingest", folder, *INGEST, "--retry-failed")   # damaged as before
    assert again.code == 1 and "1 file was given up" in again.err and attempts(cli) == [4]
    before = os.stat(str(path))
    path.write_bytes(good)                               # repaired: same size, same time
    os.utime(str(path), ns=(before.st_atime_ns, before.st_mtime_ns))
    plain = cli.run("ingest", folder, *INGEST)
    assert plain.code == 1 and "1 file was given up" in plain.err and addresses(cli) == []
    asked = cli.run("ingest", folder, *INGEST, "--retry-failed")
    assert asked.code == 0, asked
    assert "Ingested 1 file, 3 events" in asked.out and addresses(cli) == THREE
    after = cli.ok("ingest", folder, *INGEST)            # ingested once
    assert "were ingested before" in after.out and addresses(cli) == THREE


def test_a_given_up_file_is_read_again_when_it_changed(tmp_path):
    cli = Cli(tmp_path)
    folder, path, good = damaged(cli)
    given_up(cli, folder)
    path.write_bytes(good)
    os.utime(str(path), (NOW - 600, NOW - 600))          # another modification time
    changed = cli.run("ingest", folder, *INGEST)
    assert changed.code == 0, changed
    assert "Ingested 1 file, 3 events" in changed.out and addresses(cli) == THREE
    assert "were ingested before" in cli.ok("ingest", folder, *INGEST).out


def test_a_good_file_beside_a_given_up_one_is_ingested_and_the_other_still_named(tmp_path):
    cli = Cli(tmp_path)
    folder, _path, _good = damaged(cli)
    given_up(cli, folder)
    os.utime(cli.write("logs/app.jsonl", LINES), (NOW - 1800, NOW - 1800))
    both = cli.run("ingest", folder, *INGEST)
    assert both.code == 1 and "Ingested 1 file, 3 events" in both.out
    assert "1 file was given up" in both.err and "app.jsonl.gz" in both.err
    assert addresses(cli) == THREE
