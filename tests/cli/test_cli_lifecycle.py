"""Data lifecycle from the terminal: `trailgrep index retention | hold | release | holds |
delete-events | deletions` and `trailgrep usage budget show | set | clear`."""

from cli_testlib import API_URL, Cli, Scripted, Terminal, denied_cli, one_error, refused, session

REMOTE = ["--api-url", API_URL, "--api-key", "tgk_test"]


# ----------------------------------------------------------------------------- retention


def test_index_retention_shows_and_sets_how_long_events_are_kept(tmp_path):
    cli = Cli(tmp_path)
    shown = cli.ok("index", "retention", "main")
    assert "retention      kept for ever\n" in shown.out and "legal hold     no\n" in shown.out
    # A shorter period removes events, so a script must say --yes ...
    refused_ = cli.run("index", "retention", "main", "--days", "90")
    one_error(refused_, 2, "shorter than the one in force", "cannot be undone",
              "Pass --yes to go ahead")
    assert cli.ok("index", "retention", "main", "--json").json()["retention_days"] is None
    assert cli.ok("index", "retention", "main", "--days", "90", "--yes").out == \
        "The index main keeps its events for 90 days.\n"
    # ... a longer one removes nothing and needs no confirmation ...
    assert cli.ok("index", "retention", "main", "--days", "365").out == \
        "The index main keeps its events for 365 days.\n"
    # ... and on a terminal the index name is typed.
    wrong = cli.run("index", "retention", "main", "--days", "30", stdin=Terminal("mian\n"))
    assert wrong.code == 1
    assert wrong.err.endswith("trailgrep: Nothing was changed: the name did not match.\n")
    typed = cli.ok("index", "retention", "main", "--days", "30", stdin=Terminal("main\n"))
    assert "Type the index name to confirm:" in typed.err
    assert cli.ok("index", "retention", "main", "--json").json()["retention_days"] == 30
    assert cli.ok("index", "retention", "main", "--forever").out == \
        "The index main keeps its events for ever.\n"
    with session(cli) as client:
        assert client.indexes.get("main")["retention_days"] is None


def test_index_retention_refuses_bad_options_and_an_unknown_index(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("index", "retention", "main", "--days", "7", "--forever"), 2,
              "--days N or --forever, not both")
    one_error(cli.run("index", "retention", "main", "--days", "0"), 2,
              "--days must be 1 or more")
    missing = cli.run("index", "retention", "nosuch", "--days", "7", "--yes")
    assert missing.code == 1 and len(missing.error_lines) == 1 and missing.out == ""
    refused(denied_cli(tmp_path / "denied"), "index", "retention", "main")


def test_indexes_is_another_spelling_of_index(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("indexes", "retention", "main").out == cli.ok("index", "retention", "main").out
    assert cli.ok("--json", "indexes", "list").json()["items"][0]["name"] == "main"
    # Only the command is respelled, never a value.
    cli.ok("index", "create", "indexes")
    assert "index          indexes\n" in cli.ok("index", "retention", "indexes").out


# ---------------------------------------------------------------------------- legal hold


def test_index_hold_and_release(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("index", "holds").out == "No index is under legal hold.\n"
    held = cli.ok("index", "hold", "main", "--reason", "Matter 42", "--reference", "M-42",
                  "--until", "2027-06-30")
    assert held.out == ("The index main is under legal hold, to review on "
                        "2027-06-30T00:00:00Z. Nothing in it is removed or can be deleted "
                        "until the hold is released.\n")
    listed = cli.ok("index", "holds").out.splitlines()
    assert listed[0].split()[:3] == ["INDEX", "SINCE", "BY"]
    assert listed[1].split()[0] == "main" and "M-42" in listed[1] and "Matter 42" in listed[1]
    assert [item["name"] for item in cli.ok("index", "holds", "--json").json()["items"]] == \
        ["main"]
    assert "legal hold     yes, since 2026-12-24T10:00:00Z, by system, reference M-42, " \
           "review on 2027-06-30T00:00:00Z\n" in cli.ok("index", "retention", "main").out
    # While the hold is on, no event of the index can be deleted, and the index cannot.
    blocked = cli.run("index", "delete-events", "main", "--query", "team=a", "--dry-run")
    # The way out is named as a command, not as the route the server names.
    one_error(blocked, 1, "under legal hold", "(trailgrep index release main --reason TEXT)")
    assert "/v1/" not in blocked.err
    assert cli.run("index", "delete", "main", "--yes").code == 1
    assert len(cli.engine.events("main")) == 6

    released = cli.ok("index", "release", "main", "--reason", "The matter is closed")
    assert released.out == "Released the legal hold of main. It keeps its events for ever.\n"
    assert cli.ok("index", "holds", "--json").json()["items"] == []
    with session(cli) as client:
        actions = [item["action"] for item in client.audit.list(limit=50)["items"]]
    assert "index.hold" in actions and "index.hold_release" in actions


def test_index_hold_and_release_fail_without_a_reason_or_a_hold(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("index", "hold", "main"), 2,
              "the following arguments are required: --reason")
    one_error(cli.run("index", "release", "main"), 2,
              "the following arguments are required: --reason")
    one_error(cli.run("index", "hold", "main", "--reason", "x", "--until", "someday"), 2,
              "--until: 'someday' is not a time")
    one_error(cli.run("index", "hold", "main", "--reason", "x", "--until", "2027-02-30"), 2,
              "--until: '2027-02-30' is not a date of the calendar")
    with session(cli) as client:
        assert client.indexes.get("main")["legal_hold"]["on"] is False
    one_error(cli.run("index", "release", "main", "--reason", "nothing to release"), 1,
              "not under legal hold")
    one_error(cli.run("index", "hold", "nosuch", "--reason", "Matter 42"), 1, "nosuch")
    refused(denied_cli(tmp_path / "denied"), "index", "holds")
    refused(denied_cli(tmp_path / "denied2"), "index", "hold", "main", "--reason", "x")
    refused(denied_cli(tmp_path / "denied3"), "index", "release", "main", "--reason", "x")


# ----------------------------------------------------------------------- deleting events


def test_index_delete_events_counts_first_and_deletes_only_when_confirmed(tmp_path):
    cli = Cli(tmp_path)
    dry = cli.ok("index", "delete-events", "main", "--query", "team=a", "--start", "-1d",
                 "--dry-run")
    lines = dry.out.splitlines()
    assert lines[0] == ("3 events of main match team=a between 2026-12-23T10:00:00Z and "
                        "2026-12-24T10:00:01Z.")
    assert lines[2].split()[:2] == ["_TIME", "_TYPE"] and len(lines) == 8
    assert lines[-1] == "Nothing was deleted (--dry-run)."
    assert cli.ok("index", "delete-events", "main", "--query", "team=a", "--start", "-1d",
                  "--dry-run", "--json").json()["count"] == 3
    # With no lower bound the sentence names only the end of the range.
    assert cli.ok("index", "delete-events", "main", "--query", "team=a", "--start", "all",
                  "--dry-run").out.splitlines()[0] == \
        "3 events of main match team=a up to 2026-12-24T10:00:01Z."

    # Without a terminal a deletion needs --yes, and nothing is deleted without it.
    asked = cli.run("index", "delete-events", "main", "--query", "team=a", "--start", "-1d",
                    "--reason", "A test tenant")
    one_error(asked, 2, "Deleting 3 events from main cannot be undone", "Pass --yes")
    wrong = cli.run("index", "delete-events", "main", "--query", "team=a", "--start", "-1d",
                    "--reason", "A test tenant", stdin=Terminal("other\n"))
    assert wrong.code == 1
    assert wrong.err.endswith("trailgrep: Nothing was deleted: the name did not match.\n")
    assert cli.ok("query", "team=a", "--json").json()["meta"]["matched"] == 3
    assert cli.ok("index", "deletions", "main").out == "Nothing was deleted from main.\n"

    done = cli.ok("index", "delete-events", "main", "--query", "team=a", "--start", "-1d",
                  "--reason", "A test tenant", stdin=Terminal("main\n"))
    out = done.out.splitlines()
    ident = cli.ok("index", "deletions", "main", "--json").json()["items"][0]["id"]
    assert out[-3] == "Deleted 3 events from main: request %s (pending)." % ident
    assert "hidden from every query now" in out[-2] and "rewrites the splits" in out[-2]
    assert out[-1] == "Follow it with: trailgrep index deletions main --id %s" % ident
    # The events are gone from every query at once; the others are untouched.
    assert cli.ok("query", "team=a", "--json").json()["meta"]["matched"] == 0
    assert cli.ok("query", "team=b", "--json").json()["meta"]["matched"] == 3

    listed = cli.ok("index", "deletions", "main").out.splitlines()
    assert listed[0].split()[:4] == ["ID", "STATE", "EVENTS", "QUERY"]
    assert listed[1].split()[:4] == [ident, "pending", "3", "team=a"]
    one = cli.ok("index", "deletions", "main", "--id", ident)
    assert "reason         A test tenant\n" in one.out and "state          pending\n" in one.out
    assert "note: Pending: the events are hidden from every query" in one.err
    with session(cli) as client:
        deleted = [item for item in client.audit.list(limit=50)["items"]
                   if item["action"] == "events.delete"]
    assert len(deleted) == 1 and deleted[0]["source"] == "cli"


def test_index_delete_events_with_yes_and_with_nothing_to_delete(tmp_path):
    cli = Cli(tmp_path)
    done = cli.ok("index", "delete-events", "main", "--query", "team=b", "--start", "-1d",
                  "--reason", "A test tenant", "--yes", "--json").json()
    assert done["count"] == 3 and done["state"] == "pending" and done["id"].startswith("del_")
    none = cli.ok("index", "delete-events", "main", "--query", "team=zzz", "--start", "-1d",
                  "--reason", "A test tenant", "--yes")
    assert none.out.splitlines()[-1] == "Nothing was deleted: no event matches."
    assert len(cli.ok("index", "deletions", "main", "--json").json()["items"]) == 1


def test_index_delete_events_refuses_what_it_cannot_do(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("index", "delete-events", "main", "--query", "team=a"), 2,
              "A deletion needs --reason TEXT", "--dry-run")
    one_error(cli.run("index", "delete-events", "main"), 2,
              "the following arguments are required: --query")
    staged = cli.run("index", "delete-events", "main", "--query", "team=a | stats count()",
                     "--start", "-1d", "--dry-run")
    one_error(staged, 1, "A deletion takes a filter only")
    one_error(cli.run("index", "delete-events", "main", "--query", "team=a", "--start",
                      "whenever", "--dry-run"), 2, "--start: 'whenever' is not a time")
    assert cli.run("index", "delete-events", "nosuch", "--query", "team=a", "--dry-run").code == 1
    one_error(cli.run("index", "deletions", "main", "--id", "del_nope"), 1,
              "has no deletion with the id del_nope")
    assert len(cli.engine.events("main")) == 6
    refused(denied_cli(tmp_path / "denied"), "index", "delete-events", "main", "--query",
            "team=a", "--dry-run")
    refused(denied_cli(tmp_path / "denied2"), "index", "deletions", "main")


def test_index_delete_events_sends_the_count_it_showed(tmp_path):
    preview = {"index": "main", "query": "team=a", "start": "2026-12-23T10:00:00Z",
               "end": "2026-12-24T10:00:01Z", "count": 2, "samples": [], "dry_run": True,
               "copies": {"alerts": 1, "detections": 0, "cases": 2, "complete": False}}
    transport = Scripted((200, preview), (201, dict(preview, id="del_1", state="pending",
                                                    dry_run=False)))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    done = cli.ok("index", "delete-events", "main", "--query", "team=a", "--start", "-1d",
                  "--reason", "A test tenant", "--yes", *REMOTE, data_dir=False)
    assert [call["body"]["dry_run"] for call in transport.calls] == [True, False]
    assert transport.calls[1]["body"] == {
        "query": "team=a", "start": "2026-12-23T10:00:00Z", "end": "2026-12-24T10:00:01Z",
        "reason": "A test tenant", "dry_run": False, "confirm": 2}
    assert "note: Copies of matching events are kept in 1 alerts, 2 cases" in done.err
    assert "not every event was checked" in done.err


# ---------------------------------------------------------------------------- the budget


def test_usage_budget_show_set_and_clear(tmp_path):
    cli = Cli(tmp_path)
    assert "budget                   none\n" in cli.ok("usage", "budget", "show").out
    saved = cli.ok("usage", "budget", "set", "--monthly-gb", "500", "--warn-at", "0.5,1.0",
                   "--on-exceed", "pause")
    assert saved.out.splitlines()[0] == "Saved the ingest budget."
    assert "budget                   500.00 GB a month\n" in saved.out
    assert "when reached             pause every connection\n" in saved.out
    assert [line.split() for line in saved.out.splitlines()[-2:]] == \
        [["50%", "250.00", "GB", "no"], ["100%", "500.00", "GB", "no"]]
    with session(cli) as client:
        api = client.usage.budget()
    assert cli.ok("usage", "budget", "show", "--json").json() == api
    assert api["budget"] == {"monthly_gb": 500.0, "warn_at": [0.5, 1.0], "on_exceed": "pause",
                             "budget_sink_id": None, "connection_caps": []}
    # What is left out keeps its value.
    cli.ok("usage", "budget", "set", "--on-exceed", "notify")
    kept = cli.ok("usage", "budget", "show", "--json").json()["budget"]
    assert kept["monthly_gb"] == 500.0 and kept["warn_at"] == [0.5, 1.0]
    assert kept["on_exceed"] == "notify"
    cleared = cli.ok("usage", "budget", "clear")
    assert cleared.out.splitlines()[0] == "Removed the ingest budget."
    assert cli.ok("usage", "budget", "show", "--json").json()["budget"] is None


def test_usage_budget_set_refuses_bad_values(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("usage", "budget", "set"), 2, "Say what to set")
    one_error(cli.run("usage", "budget", "set", "--monthly-gb", "0"), 2,
              "--monthly-gb must be more than 0")
    one_error(cli.run("usage", "budget", "set", "--on-exceed", "pause"), 2,
              "There is no budget yet: give --monthly-gb N as well")
    one_error(cli.run("usage", "budget", "set", "--monthly-gb", "5", "--warn-at", "half"), 2,
              "--warn-at: 'half' is not a list of fractions")
    one_error(cli.run("usage", "budget", "set", "--monthly-gb", "5", "--on-exceed", "explode"),
              2, "invalid choice: 'explode'")
    one_error(cli.run("usage", "budget", "set", "--monthly-gb", "5", "--cap", "con_1"), 2,
              "--cap: write CONNECTION=GB")
    unknown = cli.run("usage", "budget", "set", "--monthly-gb", "5", "--sink", "snk_nope")
    assert unknown.code == 1 and len(unknown.error_lines) == 1 and unknown.out == ""
    assert cli.ok("usage", "budget", "show", "--json").json()["budget"] is None
    refused(denied_cli(tmp_path / "denied"), "usage", "budget", "show")
    refused(denied_cli(tmp_path / "denied2"), "usage", "budget", "clear")
    refused(denied_cli(tmp_path / "denied3"), "usage", "budget", "set", "--monthly-gb", "5")
