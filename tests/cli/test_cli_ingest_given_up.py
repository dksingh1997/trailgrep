"""`trailgrep ingest` and a file it could not read.

A file that could not be opened (a permission that is missing, a mount that is away)
is tried again by every run, however often that happened. A file that failed three
times for what it holds is given up: the command says so by name and ends with status
1 for as long as that is so, and never says that the file was ingested. It is read
again when it changes, or with `--retry-failed`.
"""

import contextlib
import errno
import gzip
import json
import os
import sqlite3

import pytest

from cli_testlib import NOW, REPO, Cli

from trailgrep.cli.parser import build_parser, walk
from trailgrep.objstore import LocalStore

INGEST = ("--source", "custom:json", "--index", "app-logs", "--all-files")
THREE = ["203.0.113.10", "203.0.113.20", "203.0.113.30"]
LINES = "".join(
    json.dumps({"timestamp": "2026-12-24T09:%02d:00Z" % minute, "msg": "sign-in",
                "user": "alice@example.com", "src_ip": "203.0.113.%d" % minute}) + "\n"
    for minute in (10, 20, 30))

@pytest.fixture(params=["its mode", "the store"])
def unreadable(request, monkeypatch):
    """How a file is made one that cannot be opened, for the length of a `with`: by
    its mode, which does not hold root back, so that way is left out for root; or by
    a store that refuses the file with the same error, whoever runs the tests."""
    if request.param == "its mode":
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            pytest.skip("root reads a file whatever its mode")

        @contextlib.contextmanager
        def by_mode(path):
            os.chmod(path, 0)
            try:
                yield
            finally:
                os.chmod(path, 0o644)            # the permission is given back

        return by_mode

    @contextlib.contextmanager
    def by_store(path):
        real = LocalStore._reader

        def reader(self, key, etag):
            if key == os.path.basename(path):
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real(self, key, etag)

        with monkeypatch.context() as refusing:
            refusing.setattr(LocalStore, "_reader", reader)
            yield

    return by_store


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


def runs_without_permission(cli, folder, path, runs, unreadable):
    with unreadable(path):
        for _ in range(runs):
            refused = cli.run("ingest", folder, *INGEST)
            assert refused.code == 1 and "Run the command again to retry" in refused.err
            assert "ingested before" not in refused.out
            assert "no file was found" not in refused.out
            assert "given up" not in refused.out + refused.err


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


def test_a_file_that_could_not_be_opened_three_times_is_read_once_it_can_be(
        tmp_path, unreadable):
    """Giving the permission back changes neither the size nor the time of the file."""
    cli = Cli(tmp_path)
    folder, path = app_logs(cli)
    runs_without_permission(cli, folder, path, 3, unreadable)
    fourth = cli.run("ingest", folder, *INGEST)
    assert addresses(cli) == THREE, (
        "the file can be read again and holds 3 events; the command ended with status "
        "%d, said %r, and the index holds %d events"
        % (fourth.code, fourth.out.strip(), len(addresses(cli))))
    assert fourth.code == 0 and "Ingested 1 file, 3 events" in fourth.out
    fifth = cli.ok("ingest", folder, *INGEST)            # ingested once
    assert "were ingested before" in fifth.out and addresses(cli) == THREE


def test_a_file_that_cannot_be_opened_is_tried_by_every_run(tmp_path, unreadable):
    cli = Cli(tmp_path)
    folder, path = app_logs(cli)
    runs_without_permission(cli, folder, path, 7, unreadable)
    assert attempts(cli) == [0]                          # none of its attempts is used up
    assert "Ingested 1 file, 3 events" in cli.ok("ingest", folder, *INGEST).out
    assert addresses(cli) == THREE


def test_control_after_two_such_runs_the_file_is_read(tmp_path, unreadable):
    cli = Cli(tmp_path)
    folder, path = app_logs(cli)
    runs_without_permission(cli, folder, path, 2, unreadable)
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


def test_a_command_that_watches_says_that_a_file_is_given_up_when_it_gives_it_up(tmp_path):
    """Not only in the answer at its end. It is said once, in the round of the third
    failure, and the command still ends with status 1 and the name of the file."""
    naps = []

    def nap(seconds):
        naps.append(seconds)
        if len(naps) == 5:
            raise KeyboardInterrupt()

    cli = Cli(tmp_path, sleep=nap)
    folder, _path, _good = damaged(cli)
    watched = cli.run("ingest", folder, *INGEST, "--watch")
    said = [line for line in watched.err.splitlines() if line.startswith("note: ")]
    assert len(said) == 1, (
        "the file failed in the first three of five rounds and was given up in the "
        "third; the command said so %d times while it ran: %s" % (len(said), said))
    assert "1 file was given up after 3 failed attempts" in said[0]
    assert "app.jsonl.gz" in said[0] and "--retry-failed" in said[0]
    assert watched.code == 1 and len(watched.error_lines) == 1, watched
    assert "1 file was given up after 3 failed attempts" in watched.error_lines[0]
    assert attempts(cli) == [3] and addresses(cli) == []


def test_the_specification_of_the_command_line_lists_every_option_of_ingest():
    """`docs/spec/cli.md` is the list of the commands and their options: a page that
    shows an option it does not have is taken to be wrong."""
    tree = build_parser()
    ingest = [command for path, command, _help in walk(tree) if path == ("ingest",)][0]
    everywhere = set(option for action in tree._actions for option in action.option_strings)
    own = sorted(option for action in ingest._actions for option in action.option_strings
                 if option.startswith("--") and option not in everywhere)
    assert "--retry-failed" in own and "--watch" in own and "--data-dir" not in own
    with open(os.path.join(REPO, "docs", "spec", "cli.md"), encoding="utf-8") as handle:
        rows = [line for line in handle if line.startswith("| `trailgrep ingest ")]
    assert len(rows) == 1
    missing = [option for option in own if "[%s" % option not in rows[0]
               and " %s " % option not in rows[0]]
    assert not missing, (
        "docs/spec/cli.md does not list %s of `trailgrep ingest`" % ", ".join(missing))
