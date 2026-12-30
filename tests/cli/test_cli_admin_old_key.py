"""`admin rotate-secrets` away from a key that holds a comma or outer white space.

The procedure: move the current key to `TRAILGREP_SECRET_KEY_OLD`, set
`TRAILGREP_SECRET_KEY` to the new key, restart, rotate. The old variable was cut at
commas and stripped, the current one never was, so such a key was another key once it
was moved: its secrets were "unreadable", the rotation exited 1 and told the operator
to put the key where it already was. All keys here are invented; nothing opens a socket.
"""

import pytest
from cli_testlib import Cli, session

NEW_KEY = "test-key-not-real-second-0002"
HMAC = "hmac-not-real-1"


def server_with_a_secret(tmp_path, key):
    """A data directory whose server ran with `key` and stored one sink with two inline
    secrets under it."""
    cli = Cli(tmp_path)
    cli.env["TRAILGREP_SECRET_KEY"] = key
    with session(cli) as client:
        made = client.sinks.create({"name": "hook", "type": "webhook", "config": {
            "url": "https://hooks.example.test/x", "hmac_secret": HMAC,
            "headers": {"X-Token": "header-not-real-1"}}})
        # The server accepted the key: it reads back what it stored under it.
        assert client.app.store.reveal("sinks", made["id"]).body["config"]["hmac_secret"] == HMAC
    return cli, made["id"]


@pytest.mark.parametrize("old_key", [
    "test-key-not-real,with-a-comma-0001",      # a comma inside the key
    "test-key-not-real-trailing-0001 ",         # a space at the end (a key file's last byte)
    "test-key-not-real-0001,tail",              # a comma with a short piece after it
], ids=["comma", "trailing-space", "comma-short-piece"])
def test_a_key_the_server_ran_with_can_be_rotated_away_from(tmp_path, old_key):
    cli, sink_id = server_with_a_secret(tmp_path, old_key)
    rotation = {"TRAILGREP_SECRET_KEY": NEW_KEY, "TRAILGREP_SECRET_KEY_OLD": old_key}

    status = cli.run("admin", "rotate-secrets", "--status", "--json", env=rotation)
    assert status.code == 0, status
    found = status.json()
    assert (found["old"], found["unreadable"]) == (2, 0), found
    # The server status agrees: nothing is under a key it was not given.
    shown = cli.ok("status", "--json", env=rotation).json()
    assert shown["status"] == "ok" and shown["store"]["secrets_unreadable"] == 0

    rotated = cli.run("admin", "rotate-secrets", env=rotation)
    assert rotated.code == 0, rotated
    assert "Re-encrypted 2 stored secrets" in rotated.out, rotated
    assert old_key not in rotated.out + rotated.err + status.out

    cli.env = {"TRAILGREP_SECRET_KEY": NEW_KEY}       # the old key is removed
    with session(cli) as client:
        assert client.app.store.reveal("sinks", sink_id).body["config"]["hmac_secret"] == HMAC
    again = cli.ok("admin", "rotate-secrets", "--status", "--json").json()
    assert (again["current"], again["old"], again["unreadable"]) == (2, 0, 0)


def test_an_old_variable_that_holds_no_key_names_itself(tmp_path):
    cli, _ = server_with_a_secret(tmp_path, "test-key-not-real-first-0001")
    refused = cli.run("status", env={"TRAILGREP_SECRET_KEY": NEW_KEY,
                                     "TRAILGREP_SECRET_KEY_OLD": "tail"})
    assert refused.code != 0 and "TRAILGREP_SECRET_KEY_OLD" in refused.err
    assert "TRAILGREP_SECRET_KEY must" not in refused.err
