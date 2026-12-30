"""`trailgrep config export | apply | diff` and two things a person sets on a connection.

The three commands keep "everything that is configuration, and not data, in one YAML
file", with "a check that fails a CI job when the server has drifted from the file".
Two settings of a connection were not in the file:

- `keep_rejects: false`, which says that the text of a record the connection could not
  use is never kept;
- whether the connection is paused.

So an export applied to an empty server gave a connection that pulled although it had
been paused, and that kept rejected text where that had been switched off, and `config
diff` said "The server matches" on both servers, also after either was changed behind
the file. Nothing here opens a socket: the connection is a push connection on the
in-process app.
"""

import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cli_testlib import Cli, session  # noqa: E402

NAME = "App logs"


def _server(tmp_path, keep_rejects=False, paused=True, name="first"):
    """A server with one push connection: by default one that keeps no rejected text
    and is paused."""
    cli = Cli(tmp_path / name)
    with session(cli) as client:
        made = client.connections.create({"source_type": "custom:json", "method": "push",
                                          "name": NAME, "keep_rejects": keep_rejects})
        if paused:
            client.connections.pause(made["id"])
        seen = client.connections.get(made["id"])
        assert seen["keep_rejects"] is keep_rejects
        assert seen["state"] == ("paused" if paused else "active")
    return cli


def _export(cli, tmp_path):
    path = str(tmp_path / "config.yaml")
    cli.ok("config", "export", "--out", path)
    return path


def _connection(cli):
    with session(cli) as client:
        found = [item for item in client.connections.iter() if item["name"] == NAME]
        assert len(found) == 1
        return client.connections.get(found[0]["id"])


def _document(path):
    with open(path, encoding="utf-8") as handle:
        document = yaml.safe_load(handle)
    return [item for item in document["connections"] if item["name"] == NAME][0]


def _applied(tmp_path, **how):
    """Export a server, apply the file to an empty one. Gives the second server, what
    the file says of the connection, and the connection on the second server."""
    first = _server(tmp_path, **how)
    path = _export(first, tmp_path)
    second = Cli(tmp_path / "second")
    done = second.ok("config", "apply", "-f", path)
    assert "+ created  connections/%s" % NAME in done.out
    # The check for drift passes on the new server: the file and the server match.
    assert second.ok("config", "diff", "-f", path).out.startswith("The server matches")
    return second, _document(path), _connection(second)


def test_an_export_applied_to_an_empty_server_keeps_what_was_set_on_the_connection(
        tmp_path):
    second, written, restored = _applied(tmp_path)
    assert written.get("keep_rejects") is False, sorted(written)
    assert written.get("state") == "paused", sorted(written)
    assert restored["keep_rejects"] is False, (
        "the connection was exported with keep_rejects false and came back with %r: the "
        "new server keeps the text of rejected records" % (restored["keep_rejects"],))
    assert restored["state"] == "paused", (
        "the connection was paused when it was exported and is %r on the new server"
        % (restored["state"],))
    # It was made paused, not made and then paused: its rules were never switched on.
    with session(second) as client:
        rule = client.index_rules.get(restored["index_rule_id"])
        collect = client.collect_rules.get(restored["collect_rule_id"])
        assert rule["enabled"] is False and collect["enabled"] is False
        assert rule["version"] == 1 and collect["version"] == 1


def test_an_active_connection_that_keeps_rejected_text_comes_back_the_same(tmp_path):
    """The control. Both settings are written also when they are the defaults, so that
    a later change at the server is a difference from the file."""
    _, written, restored = _applied(tmp_path, keep_rejects=True, paused=False)
    assert (written["keep_rejects"], written["state"]) == (True, "active")
    assert (restored["keep_rejects"], restored["state"]) == (True, "active")


def test_config_diff_fails_when_the_server_was_changed_behind_the_file(tmp_path):
    """The drift check of a CI job: rejected text is switched on and the connection is
    resumed at the server. `config apply` then puts the server back."""
    first = _server(tmp_path)
    path = _export(first, tmp_path)
    with session(first) as client:
        ident = [item for item in client.connections.iter() if item["name"] == NAME][0]["id"]
        client.connections.update(ident, {"keep_rejects": True})
        client.connections.resume(ident)
    differs = first.run("config", "diff", "-f", path)
    assert differs.code == 1, differs.out
    assert "connections/%s" % NAME in differs.out
    assert "keep_rejects" in differs.out and "state" in differs.out

    done = first.ok("config", "apply", "-f", path)
    assert "~ updated  connections/%s" % NAME in done.out
    back = _connection(first)
    assert (back["keep_rejects"], back["state"]) == (False, "paused")
    assert first.ok("config", "diff", "-f", path).out.startswith("The server matches")


def test_a_file_that_says_active_resumes_a_connection_that_was_paused_behind_it(tmp_path):
    first = _server(tmp_path, keep_rejects=True, paused=False)
    path = _export(first, tmp_path)
    with session(first) as client:
        ident = [item for item in client.connections.iter() if item["name"] == NAME][0]["id"]
        client.connections.pause(ident)
    assert first.run("config", "diff", "-f", path).code == 1
    first.ok("config", "apply", "-f", path)
    assert _connection(first)["state"] == "active"


def test_a_file_with_a_state_that_is_none_is_refused_in_words(tmp_path):
    first = _server(tmp_path)
    path = _export(first, tmp_path)
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    assert "state: paused" in text
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text.replace("state: paused", "state: asleep"))
    second = Cli(tmp_path / "second")
    refused = second.run("config", "apply", "-f", path)
    assert refused.code != 0
    assert "asleep" in refused.out + refused.err
    with session(second) as client:
        assert [item for item in client.connections.iter()] == []


def test_the_api_creates_a_connection_paused_and_refuses_another_state(tmp_path):
    cli = Cli(tmp_path / "api")
    with session(cli) as client:
        made = client.connections.create({"source_type": "custom:json", "method": "push",
                                          "name": NAME, "state": "paused"})
        assert made["state"] == "paused"
        assert any("created paused" in note for note in made["notes"]), made["notes"]
        assert client.connections.resume(made["id"])["state"] == "active"
        from trailgrep.sdk import ApiError
        with pytest.raises(ApiError) as refused:
            client.connections.create({"source_type": "custom:json", "method": "push",
                                       "name": "Other", "state": "asleep"})
        assert refused.value.status == 400 and "state" in refused.value.message
        assert [item["name"] for item in client.connections.iter()] == [NAME]
