"""`trailgrep export` when the server cannot finish the file.

The server says what the file holds before its first byte. When it then cannot read a
page, the download ends part way. The command fails with the reason and writes nothing:
half a file under the name that was asked for would be taken for the file.
"""

import os

from cli_testlib import Cli, one_error, stamp

from trailgrep.sdk import ApiError

#: A page of ten events, and a read that stops after forty.
LIMITS = {"TRAILGREP_QUERY_MAX_LIMIT": "10", "TRAILGREP_QUERY_MAX_SCAN": "40"}


def events():
    """Thirty events that match `wh*:alice`, two hundred that the engine finds and the
    row check drops (the name is in another field), and five more that match."""
    found = [{"_time": stamp(10 + 10 * number), "who": "alice", "key": "new-%d" % number}
             for number in range(30)]
    found += [{"_time": stamp(400 + 10 * number), "who": "bob", "seen": "alice"}
              for number in range(200)]
    found += [{"_time": stamp(3000 + 10 * number), "who": "alice", "key": "old-%d" % number}
              for number in range(5)]
    return found


def test_an_export_that_stops_part_way_fails_and_writes_no_file(tmp_path):
    cli = Cli(tmp_path)
    cli.engine.add("main", events())
    target = str(tmp_path / "alice.jsonl")
    failed = cli.run("export", "wh*:alice", "--out", target, env=LIMITS)
    one_error(failed, 1, "ended before it was whole", "scan limit", "after 30 rows")
    assert failed.out == ""
    assert not os.path.exists(target) and not os.path.exists(target + ".part")
    # To standard output: not a row of the half that arrived.
    piped = cli.run("export", "wh*:alice", "--out", "-", "--format", "jsonl", env=LIMITS)
    one_error(piped, 1, "ended before it was whole")
    assert piped.out == ""
    # A file that is already there keeps what it held.
    with open(target, "w", encoding="utf-8") as handle:
        handle.write("from an earlier run\n")
    one_error(cli.run("export", "wh*:alice", "--out", target, env=LIMITS), 1, "scan limit")
    with open(target, encoding="utf-8") as handle:
        assert handle.read() == "from an earlier run\n"
    # With a range the scan limit does not stop in, the same query is exported whole.
    whole = cli.ok("export", "wh*:alice", "--out", target, "--start", "-5m", "--json",
                   env=LIMITS)
    assert whole.json()["rows"] == 30


def test_a_download_a_server_broke_off_fails_and_writes_no_file(tmp_path):
    def broke_off(method, path, query, body, headers):
        raise ApiError(0, "incomplete_response", "The response ended before it was whole "
                       "(8 bytes arrived), so none of it is kept. Run the request again.")

    cli = Cli(tmp_path, transport_factory=lambda url: broke_off)
    target = str(tmp_path / "remote.csv")
    failed = cli.run("export", "team=a", "--out", target, "--api-url",
                     "https://trailgrep.example.com", "--api-key", "tgk_test", data_dir=False)
    one_error(failed, 1, "ended before it was whole (8 bytes arrived)")
    assert not os.path.exists(target) and not os.path.exists(target + ".part")
