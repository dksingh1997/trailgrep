"""`trailgrep rules backtest-all`: the bulk backtest from the command line."""

import os

from cli_testlib import API_URL, RULE, Cli, Scripted, Terminal, denied_cli, one_error, refused

ACTIVE = RULE.replace("status: staging", "status: active")
QUIET = (RULE.replace("test.team-a-seen", "test.team-z-seen")
         .replace("Team a was seen", "Team z was seen")
         .replace("status: staging", "status: active")
         .replace("severity: high", "severity: low")
         .replace("query: team=a", "query: team=z").split("tests:")[0])
REMOTE = ["--api-url", API_URL, "--api-key", "tgk_test"]

RUNNING = {"id": "bt_1", "state": "running", "rules_total": 2, "rules_done": 1,
           "rules_fired": 1, "would_raise": 3, "started_by": "dana",
           "started_at": "2026-12-24T10:00:00.000Z", "finished_at": None, "error": None,
           "request": {"start": "2026-12-17T10:00:00.000Z", "end": "2026-12-24T10:00:00.000Z",
                       "open_alerts": False, "notify": False, "rules": 2}}
DONE = dict(RUNNING, state="done", rules_done=2, finished_at="2026-12-24T10:00:09.000Z",
            summary={"rules_selected": 2, "rules_run": 2, "rules_fired": 1, "rules_failed": 1,
                     "rules_waiting": 0, "would_raise": 3, "partial": True,
                     "unknown_rule_ids": [], "rules_over_limit": 0, "open_alerts": False},
            rules=[{"rule_id": "aws.iam.backdoor-user-created", "severity": "high",
                    "status": "active", "would_raise": 3, "suppressed": 1, "group_count": 2,
                    "first_at": "2026-12-20T08:00:00.000Z",
                    "last_at": "2026-12-23T19:30:00.000Z", "partial": True},
                   {"rule_id": "okta.session.quiet", "severity": "low", "status": "active",
                    "would_raise": 0, "suppressed": 0, "group_count": 0},
                   {"rule_id": "test.broken", "severity": "low", "status": "active",
                    "would_raise": 0, "error": "the query cannot be read"}])


def with_rules(tmp_path, **parts):
    cli = Cli(tmp_path, **parts)
    cli.write("rules/team-a.yml", ACTIVE)
    path = cli.write("rules/team-z.yml", QUIET)
    cli.ok("rules", "sync", os.path.dirname(path))
    return cli


def remote(tmp_path, *answers, **parts):
    transport = Scripted(*answers)
    cli = Cli(tmp_path, transport_factory=lambda url: transport, **parts)
    return cli, transport


def test_backtest_all_lists_the_rules_that_would_have_fired_and_writes_nothing(tmp_path):
    cli = with_rules(tmp_path)
    shown = cli.ok("rules", "backtest-all", "--start", "-1h")
    lines = shown.out.splitlines()
    assert lines[0] == ("Checked 2 rules from 2026-12-24T09:00:00Z to 2026-12-24T10:00:00Z: "
                        "1 would have raised 1 alert.")
    assert lines[2].split() == ["RULE", "SEVERITY", "STATUS", "ALERTS", "SUPPRESSED", "GROUPS",
                                "FIRST", "LAST", "NOTE"]
    assert lines[3].split()[:4] == ["test.team-a-seen", "high", "active", "1"]
    assert len(lines) == 4                                   # the quiet rule is not listed
    assert cli.ok("alerts", "list", "--json").json()["items"] == []

    everything = cli.ok("rules", "backtest-all", "--start", "-1h", "--all").out.splitlines()
    assert sorted(line.split()[0] for line in everything[3:]) == \
        ["test.team-a-seen", "test.team-z-seen"]

    job = cli.ok("rules", "backtest-all", "--start", "-1h", "--json").json()
    assert job["state"] == "done" and job["summary"]["would_raise"] == 1
    assert sorted(row["rule_id"] for row in job["rules"]) == \
        ["test.team-a-seen", "test.team-z-seen"]
    assert job["request"]["open_alerts"] is False


def test_backtest_all_selects_rules_and_says_when_nothing_fired(tmp_path):
    cli = with_rules(tmp_path)
    quiet = cli.ok("rules", "backtest-all", "--start", "-1h", "--severity", "low")
    assert quiet.out.splitlines() == [
        "Checked 1 rule from 2026-12-24T09:00:00Z to 2026-12-24T10:00:00Z: 0 would have "
        "raised 0 alerts.",
        "No rule would have fired. Pass --all to list the rules that were checked."]
    none = cli.ok("rules", "backtest-all", "--start", "-1h", "--status", "paused")
    assert "No rule matches the selection." in none.out
    named = cli.ok("rules", "backtest-all", "--start", "-1h", "--rule", "test.team-a-seen",
                   "--rule", "no.such-rule", "--index", "main", "--step", "15m",
                   "--max-rules", "5")
    assert "Checked 1 rule " in named.out and "test.team-a-seen" in named.out
    assert "note: No rule has the id no.such-rule." in named.err
    capped = cli.ok("rules", "backtest-all", "--start", "-1h", "--max-rules", "1")
    assert "Checked 1 rule " in capped.out
    assert "note: 1 rule was left out by --max-rules." in capped.err
    # A range with no events of team a: nothing would have fired.
    old = cli.ok("rules", "backtest-all", "--start", "-3d", "--end", "-2d")
    assert "0 would have raised 0 alerts." in old.out


def test_backtest_all_sends_the_selection_to_the_server(tmp_path):
    cli, transport = remote(tmp_path, (200, DONE))
    cli.ok("rules", "backtest-all", "--start", "-30d", "--end", "-1d",
           "--rule", "a.one,a.two", "--rule", "a.three", "--pack", "aws-core",
           "--source-type", "aws:cloudtrail", "--severity", "high", "--severity", "critical",
           "--status", "staging", "--index", "backfill-2026", "--max-rules", "40",
           "--step", "15m", *REMOTE, data_dir=False)
    call = transport.calls[0]
    assert (call["method"], call["path"]) == ("POST", "/v1/rules/backtest")
    assert call["body"] == {
        "start": "2026-11-24T10:00:00Z", "end": "2026-12-23T10:00:00Z",
        "rule_ids": ["a.one", "a.two", "a.three"], "pack_ids": ["aws-core"],
        "source_types": ["aws:cloudtrail"], "severity": ["high", "critical"],
        "status": "staging", "index": "backfill-2026", "max_rules": 40, "step": "15m",
        "wait_seconds": 20.0}
    assert len(transport.calls) == 1


def test_backtest_all_prints_the_result_with_its_notes(tmp_path):
    cli, _ = remote(tmp_path, (200, DONE))
    shown = cli.ok("rules", "backtest-all", *REMOTE, data_dir=False)
    lines = shown.out.splitlines()
    assert lines[0] == ("Checked 2 rules from 2026-12-17T10:00:00Z to 2026-12-24T10:00:00Z: "
                        "1 would have raised 3 alerts.")
    assert [line.split()[0] for line in lines[3:]] == \
        ["aws.iam.backdoor-user-created", "test.broken"]
    assert "at least: a read limit was reached" in lines[3]
    assert "failed: the query cannot be read" in lines[4]
    assert "note: 1 rule could not be checked; the note column says why." in shown.err
    assert "note: A read limit was reached for some rules" in shown.err


def test_backtest_all_asks_until_the_check_has_ended(tmp_path):
    naps = []
    cli, transport = remote(tmp_path, (202, RUNNING), (200, RUNNING), (200, DONE),
                            sleep=naps.append)
    shown = cli.ok("rules", "backtest-all", "--wait", "60", *REMOTE, data_dir=False)
    assert [(call["method"], call["path"]) for call in transport.calls] == [
        ("POST", "/v1/rules/backtest"), ("GET", "/v1/rules/backtest/bt_1"),
        ("GET", "/v1/rules/backtest/bt_1")]
    assert naps == [2.0, 2.0]
    assert "1 would have raised 3 alerts." in shown.out


def test_backtest_all_that_does_not_finish_in_time_fails_and_names_the_job(tmp_path):
    cli, transport = remote(tmp_path, (202, RUNNING), (200, RUNNING))
    late = cli.run("rules", "backtest-all", "--wait", "24", *REMOTE, data_dir=False)
    one_error(late, 1, "The check bt_1 did not finish within 24 seconds",
              "still running on the server")
    assert late.out == ("The check bt_1 is running: 1 of 2 rules done, 1 would have fired so "
                        "far.\n")
    assert "note: Read the result later with: trailgrep rules backtest-all --job bt_1" in late.err
    assert transport.calls[0]["body"]["wait_seconds"] == 20.0
    assert len(transport.calls) == 3          # 20 s on the server, then two more asks


def test_backtest_all_with_wait_zero_starts_the_check_and_prints_its_id(tmp_path):
    cli, transport = remote(tmp_path, (202, RUNNING))
    started = cli.ok("rules", "backtest-all", "--wait", "0", *REMOTE, data_dir=False)
    assert started.out.startswith("The check bt_1 is running: ")
    assert "trailgrep rules backtest-all --job bt_1" in started.err
    assert transport.calls[0]["body"]["async"] is True
    assert len(transport.calls) == 1
    assert cli.ok("rules", "backtest-all", "--wait", "0", "--json", *REMOTE,
                  data_dir=False).json()["id"] == "bt_1"
    one_error(Cli(tmp_path / "local").run("rules", "backtest-all", "--wait", "0"), 2,
              "On a data directory the check runs inside this command")


def test_backtest_all_shows_lists_and_cancels_earlier_checks(tmp_path):
    cli = with_rules(tmp_path)
    assert cli.ok("rules", "backtest-all", "--list").out.startswith("No check is kept.")
    job = cli.ok("rules", "backtest-all", "--start", "-1h", "--json").json()["id"]
    again = cli.ok("rules", "backtest-all", "--job", job)
    assert "1 would have raised 1 alert." in again.out and "test.team-a-seen" in again.out
    listed = cli.ok("rules", "backtest-all", "--list")
    assert listed.out.splitlines()[0].split()[:3] == ["ID", "STATE", "STARTED"]
    assert listed.out.splitlines()[1].split()[:2] == [job, "done"]
    kept = cli.ok("rules", "backtest-all", "--list", "--json").json()
    assert [item["id"] for item in kept["items"]] == [job] and kept["kept"] >= 1

    server, transport = remote(tmp_path / "remote", (200, dict(RUNNING, state="cancelled")),
                               (200, dict(DONE, state="cancelled")))
    stopped = server.ok("rules", "backtest-all", "--job", "bt_1", "--cancel", *REMOTE,
                        data_dir=False)
    assert [(call["method"], call["path"]) for call in transport.calls] == [
        ("DELETE", "/v1/rules/backtest/bt_1"), ("GET", "/v1/rules/backtest/bt_1")]
    assert "note: The check was stopped after 2 of 2 rules." in stopped.err


def test_backtest_all_opens_alerts_only_when_asked_and_confirmed(tmp_path):
    cli = with_rules(tmp_path)
    one_error(cli.run("rules", "backtest-all", "--start", "-1h", "--open-alerts"), 2,
              "--open-alerts opens real alerts", "Pass --yes to go ahead")
    refused_ = cli.run("rules", "backtest-all", "--start", "-1h", "--open-alerts",
                       stdin=Terminal("no\n"))
    assert refused_.code == 1
    assert refused_.err.endswith("trailgrep: Nothing was run: the answer was not yes.\n")
    assert cli.ok("alerts", "list", "--json").json()["items"] == []

    opened = cli.ok("rules", "backtest-all", "--start", "-1h", "--open-alerts", "--yes")
    assert "Opened 1 alert (0 already existed, 0 muted, 0 not opened)." in opened.out
    assert "1 opened, 0 already there" in opened.out
    alerts = cli.ok("alerts", "list", "--json").json()["items"]
    assert [item["rule_id"] for item in alerts] == ["test.team-a-seen"]
    # Running it again does not open the same alert twice.
    twice = cli.ok("rules", "backtest-all", "--start", "-1h", "--open-alerts",
                   stdin=Terminal("yes\n"))
    assert "Opened 0 alerts (1 already existed, 0 muted, 0 not opened)." in twice.out
    assert len(cli.ok("alerts", "list", "--json").json()["items"]) == 1


def test_backtest_all_refuses_options_that_do_not_go_together(tmp_path):
    cli = with_rules(tmp_path)
    one_error(cli.run("rules", "backtest-all", "--start", "now", "--end", "-1h"), 2,
              "--start must be before --end")
    one_error(cli.run("rules", "backtest-all", "--notify"), 2,
              "--notify goes with --open-alerts")
    one_error(cli.run("rules", "backtest-all", "--cancel"), 2, "name it with --job ID")
    one_error(cli.run("rules", "backtest-all", "--job", "bt_1", "--rule", "a.one",
                      "--open-alerts"), 2, "--job shows a check that was started earlier",
              "Leave out --rule, --open-alerts")
    one_error(cli.run("rules", "backtest-all", "--list", "--severity", "high"), 2,
              "--list shows the checks that were started earlier", "Leave out --severity")
    one_error(cli.run("rules", "backtest-all", "--list", "--job", "bt_1"), 2,
              "give one of the two")
    one_error(cli.run("rules", "backtest-all", "--wait", "-1"), 2,
              "--wait must be 0 or more seconds")
    one_error(cli.run("rules", "backtest-all", "--max-rules", "0"), 2,
              "--max-rules must be 1 or more")
    one_error(cli.run("rules", "backtest-all", "--severity", "loud"), 2,
              "invalid choice: 'loud'")
    one_error(cli.run("rules", "backtest-all", "--start", "yesterday-ish"), 2, "--start")


def test_backtest_all_fails_for_an_unknown_job_a_failed_check_and_a_refusal(tmp_path):
    cli = with_rules(tmp_path)
    missing = cli.run("rules", "backtest-all", "--job", "bt_nosuch")
    one_error(missing, 1, "No such backtest")
    assert missing.out == ""
    one_error(cli.run("rules", "backtest-all", "--start", "-1h", "--index", "two words"), 1,
              "`index` must be one index name")
    one_error(cli.run("rules", "backtest-all", "--start", "-1h", "--step", "soon"), 1,
              "`step` must be a duration")

    server, _ = remote(tmp_path / "failed", (200, dict(
        RUNNING, state="failed", error={"code": "engine_unavailable",
                                        "message": "the search engine did not answer"})))
    failed = server.run("rules", "backtest-all", *REMOTE, data_dir=False)
    one_error(failed, 1, "The check bt_1 failed: the search engine did not answer")
    assert failed.out == ""
    refused(denied_cli(tmp_path / "denied"), "rules", "backtest-all")
