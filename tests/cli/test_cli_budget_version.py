"""`trailgrep usage budget set | clear` save the budget from the version they read.

The server replaces the budget as a whole, so both commands read it, change what was
asked for and send every part back. A save that someone else made between the read and
the save of a command was written over with the parts the command had only read, and
the command printed "Saved the ingest budget."

The commands now send the `version` the read gave. A budget that was saved since is
not replaced: the command says so in one line, ends with status 1 and saves nothing.
Run again, it reads the budget as it is and the change goes in on top.

"Between the read and the save" is forced here: the other save is made from inside the
command, right before it sends its own. Nothing is timed.
"""

import json

from cli_testlib import API_URL, Cli, Scripted, one_error, session

from trailgrep.sdk.resources import Usage

REMOTE = ["--api-url", API_URL, "--api-key", "tgk_test"]
VIEW = {"budget": {"monthly_gb": 500.0, "warn_at": [0.8, 1.0], "on_exceed": "notify",
                   "budget_sink_id": None, "connection_caps": []},
        "month": "2026-12", "month_to_date_gb": 0.0, "projected_gb": 0.0, "used_fraction": 0.0,
        "state": "ok", "thresholds": [], "paused_connections": [], "pause_unavailable": False,
        "connection_caps": [], "checked_at": "2026-12-24T12:00:00Z"}
CONFLICT = (409, {"error": {"code": "version_conflict", "expected": 3, "actual": 4, "message": (
    "setting lifecycle.budget was changed by someone else: you sent version 3, the "
    "current version is 4; read it again and retry")}})


def meanwhile(monkeypatch, change):
    """Run `change()` once, after the command has read the budget and right before it
    sends its save."""
    real, state = Usage.set_budget, {"ran": False}

    def set_budget(self, *args, **kwargs):
        if not state["ran"]:
            state["ran"] = True
            change()
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Usage, "set_budget", set_budget)
    return state


def stored(cli):
    return cli.ok("usage", "budget", "show", "--json").json()["budget"]


def remote(tmp_path, *answers):
    transport = Scripted(*answers)
    return Cli(tmp_path, transport_factory=lambda base_url: transport), transport


def test_set_does_not_undo_what_was_saved_after_it_read(tmp_path, monkeypatch):
    """The command changes what happens at the ceiling. Someone else changes the
    warning marks after the command has read the budget."""
    cli = Cli(tmp_path)
    cli.ok("usage", "budget", "set", "--monthly-gb", "500")

    def someone_else():
        with session(cli) as other:
            other.usage.set_budget(500, warn_at=[0.5])

    state = meanwhile(monkeypatch, someone_else)

    late = cli.run("usage", "budget", "set", "--on-exceed", "pause")

    kept = stored(cli)
    assert state["ran"]
    assert (late.code, kept["warn_at"], kept["on_exceed"]) == (1, [0.5], "notify"), (
        "the warning marks were set to 50%% after the command had read the budget. The "
        "command ended with status %d, printed %r and left: %s"
        % (late.code, late.out.splitlines()[:1], kept))
    one_error(late, 1, "Someone else changed the ingest budget after this command read it",
              "nothing was saved", "Run the command again")
    assert late.out == ""
    # Run again, as the line says: it reads the budget as it is, and both changes hold.
    assert cli.ok("usage", "budget", "set", "--on-exceed", "pause").out.splitlines()[0] == \
        "Saved the ingest budget."
    kept = stored(cli)
    assert (kept["warn_at"], kept["on_exceed"], kept["monthly_gb"]) == ([0.5], "pause", 500.0)


def test_clear_does_not_drop_a_daily_cap_that_was_added_after_it_read(tmp_path, monkeypatch):
    """`clear` removes the monthly budget and keeps the daily caps of single
    connections: the caps it read."""
    cli = Cli(tmp_path)
    cli.ok("usage", "budget", "set", "--monthly-gb", "500")
    with session(cli) as client:
        made = client.app.store.create("connections", {
            "name": "Trail", "method": "s3", "index": "main", "source_type": "aws:cloudtrail"})
    cap = {"connection_id": made.id, "daily_gb": 5.0}

    def someone_else():
        with session(cli) as other:
            other.usage.set_budget(500, connection_caps=[cap])

    state = meanwhile(monkeypatch, someone_else)

    late = cli.run("usage", "budget", "clear")

    kept = stored(cli)
    assert state["ran"]
    assert (late.code, kept) == (1, {
        "monthly_gb": 500.0, "warn_at": [0.8, 1.0], "on_exceed": "notify",
        "budget_sink_id": None, "connection_caps": [cap]}), (
        "a daily cap was added after the command had read the budget. The command ended "
        "with status %d, printed %r and left: %s" % (late.code, late.out.splitlines()[:1], kept))
    one_error(late, 1, "Someone else changed the ingest budget", "nothing was saved")
    # Run again: the monthly budget goes and the cap stays, as the command promises.
    again = cli.ok("usage", "budget", "clear")
    assert again.out.splitlines()[0] == \
        "Removed the ingest budget. The caps of single connections stay."
    assert stored(cli)["monthly_gb"] is None and stored(cli)["connection_caps"] == [cap]


def test_the_first_budget_is_not_set_twice(tmp_path, monkeypatch):
    """Nobody has saved a budget, and two people set one up at the same moment."""
    cli = Cli(tmp_path)

    def someone_else():
        with session(cli) as other:
            other.usage.set_budget(900)

    meanwhile(monkeypatch, someone_else)

    late = cli.run("usage", "budget", "set", "--monthly-gb", "50", "--on-exceed", "pause")

    assert late.code == 1 and stored(cli)["monthly_gb"] == 900.0, (late, stored(cli))
    assert stored(cli)["on_exceed"] == "notify"


def test_the_version_that_was_read_is_sent_to_a_server(tmp_path):
    cli, transport = remote(tmp_path, (200, dict(VIEW, version=3)), (200, dict(VIEW, version=4)))
    cli.ok("usage", "budget", "set", "--on-exceed", "pause", *REMOTE, data_dir=False)
    assert [(call["method"], call["path"]) for call in transport.calls] == [
        ("GET", "/v1/usage/budget"), ("PUT", "/v1/usage/budget")]
    assert transport.calls[1]["body"] == {
        "monthly_gb": 500.0, "warn_at": [0.8, 1.0], "on_exceed": "pause", "version": 3}

    cli, transport = remote(tmp_path / "clear", (200, dict(VIEW, version=3)),
                            (200, dict(VIEW, budget=None, version=4)))
    cli.ok("usage", "budget", "clear", *REMOTE, data_dir=False)
    assert transport.calls[1]["body"] == {"monthly_gb": None, "version": 3}

    # No budget was ever saved: version 0, which the server takes as "still none".
    cli, transport = remote(tmp_path / "first", (200, dict(VIEW, budget=None, version=0)),
                            (200, dict(VIEW, version=1)))
    cli.ok("usage", "budget", "set", "--monthly-gb", "500", *REMOTE, data_dir=False)
    assert transport.calls[1]["body"] == {"monthly_gb": 500.0, "version": 0}


def test_a_server_that_gives_no_version_is_sent_none(tmp_path):
    """An older server does not know the field and refuses a body that has it."""
    cli, transport = remote(tmp_path, (200, VIEW), (200, VIEW))
    cli.ok("usage", "budget", "set", "--on-exceed", "pause", *REMOTE, data_dir=False)
    assert "version" not in transport.calls[1]["body"]
    cli, transport = remote(tmp_path / "odd", (200, dict(VIEW, version="3")), (200, VIEW))
    cli.ok("usage", "budget", "clear", *REMOTE, data_dir=False)
    assert "version" not in transport.calls[1]["body"]


def test_a_refusal_from_a_server_is_one_plain_line(tmp_path):
    for words in (["set", "--on-exceed", "pause"], ["clear"]):
        cli, transport = remote(tmp_path / words[0], (200, dict(VIEW, version=3)), CONFLICT)
        late = cli.run("usage", "budget", *(words + REMOTE), data_dir=False)
        line = one_error(late, 1, "Someone else changed the ingest budget", "nothing was saved")
        assert late.out == "" and "lifecycle.budget" not in line, late
        assert len(transport.calls) == 2                    # it does not try again by itself


def test_another_refusal_is_shown_as_the_server_wrote_it(tmp_path):
    answer = (400, {"error": {"code": "invalid_request", "field": "budget_sink_id",
                              "message": "`budget_sink_id` must be the id of an alert "
                                         "destination; GET /v1/sinks lists them."}})
    cli, _ = remote(tmp_path, (200, dict(VIEW, version=3)), answer)
    late = cli.run("usage", "budget", "set", "--sink", "snk_nope", *REMOTE, data_dir=False)
    one_error(late, 1, "must be the id of an alert destination")


def test_json_output_of_a_save_carries_the_new_version(tmp_path):
    cli = Cli(tmp_path)
    saved = cli.ok("usage", "budget", "set", "--monthly-gb", "500", "--json").json()
    assert saved["version"] == 1
    assert json.loads(cli.ok("usage", "budget", "show", "--json").out)["version"] == 1
