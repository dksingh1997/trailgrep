"""`alerts`, `cases` and `sinks`."""

from cli_testlib import RULE, Cli, denied_cli, one_error, refused, session

ACTIVE_RULE = RULE.replace("status: staging", "status: active")


def raise_alert(cli):
    """Store an active rule and run the detection scheduler once. Returns the alert id."""
    with session(cli) as client:
        client.rules.create(ACTIVE_RULE)
        client.app.service("detect").tick(client.app.now())
        return client.alerts.list()["items"][0]["id"]


# ---------------------------------------------------------------------------- alerts


def test_alerts_list_shows_alerts_and_filters_them(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("alerts", "list").out.startswith("No alert since 2026-12-23T10:00:00Z.")
    ident = raise_alert(cli)
    lines = cli.ok("alerts", "list").out.splitlines()
    assert lines[0].split() == ["ID", "RAISED", "SEVERITY", "STATUS", "RULE", "TITLE", "EVENTS"]
    assert lines[1].split()[:5] == [ident, "2026-12-24T10:00:00Z", "high", "open",
                                    "test.team-a-seen"]
    assert len(cli.ok("alerts", "list", "--since", "-24h", "--severity", "high", "--json")
               .json()["items"]) == 1
    assert len(cli.ok("alerts", "list", "--severity", "high", "--severity", "low", "--status",
                      "open", "--rule", "test.team-a-seen", "--limit", "5", "--json")
               .json()["items"]) == 1
    assert cli.ok("alerts", "list", "--severity", "low", "--json").json()["items"] == []
    assert cli.ok("alerts", "list", "--status", "closed", "--json").json()["items"] == []
    assert cli.ok("alerts", "list", "--rule", "other", "--json").json()["items"] == []


def test_alerts_list_refuses_bad_values_and_reports_the_servers_message(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("alerts", "list", "--since", "recently"), 2,
              "--since: 'recently' is not a time")
    one_error(cli.run("alerts", "list", "--severity", "urgent"), 2, "invalid choice: 'urgent'")
    one_error(cli.run("alerts", "list", "--limit", "0"), 2, "--limit must be 1 or more")
    refused(denied_cli(tmp_path / "remote"), "alerts", "list")


def test_alerts_show_explains_one_alert(tmp_path):
    cli = Cli(tmp_path)
    ident = raise_alert(cli)
    text = cli.ok("alerts", "show", ident).out
    assert "id           %s" % ident in text
    assert "rule         test.team-a-seen (Team a was seen)" in text
    assert "why          3 matching events in 15m." in text
    assert "\nSample events\n" in text and "198.51.100.10" in text
    shown = cli.ok("alerts", "show", ident, "--json").json()
    assert shown["id"] == ident and len(shown["sample_events"]) == 3


def test_alerts_show_fails_for_an_unknown_alert(tmp_path):
    cli = Cli(tmp_path)
    result = cli.run("alerts", "show", "alr_nope")
    one_error(result, 1, "No such alert.", "/v1/alerts/alr_nope")
    assert result.out == ""
    one_error(cli.run("alerts", "show"), 2, "the following arguments are required: id")


# ----------------------------------------------------------------------------- cases


def test_cases_list_and_show(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("cases", "list").out.startswith("No case matches.")
    alert = raise_alert(cli)
    with session(cli) as client:
        case = client.cases.create({"title": "Odd sign-ins", "severity": "high"})
        client.cases.link_alerts(case["id"], [alert])
        client.cases.add_task(case["id"], "Ask the user")
    row = cli.ok("cases", "list").out.splitlines()[1].split()
    assert row[0] == case["id"] and row[-2] == "1"
    assert cli.ok("cases", "list", "--status", "resolved", "--json").json()["items"] == []
    assert len(cli.ok("cases", "list", "--status", "open", "--json").json()["items"]) == 1
    one_error(cli.run("cases", "list", "--status", "closed"), 2, "invalid choice: 'closed'")
    text = cli.ok("cases", "show", case["id"]).out
    assert "title        Odd sign-ins" in text and "tasks        0 of 1 done" in text
    assert "\nAlerts\n" in text and alert in text and "Ask the user" in text
    assert cli.ok("cases", "show", case["id"], "--json").json()["alert_count"] == 1


def test_cases_show_fails_for_an_unknown_case(tmp_path):
    cli = Cli(tmp_path)
    result = cli.run("cases", "show", "case_nope")
    one_error(result, 1, "case_nope")
    assert result.out == ""
    refused(denied_cli(tmp_path / "remote"), "cases", "list")


# ----------------------------------------------------------------------------- sinks


def sink_cli(tmp_path, answer):
    """A command line whose sinks answer a test with `answer` instead of calling out."""
    cli = Cli(tmp_path)
    calls = []

    def stub(app):
        real = app.service("detect").sinks

        def test(sink_id):
            calls.append(sink_id)
            return dict(answer) if real.store.exists("sinks", sink_id) else None

        real.test = test

    cli.prepare.append(stub)
    cli.calls = calls
    with session(cli) as client:
        cli.sink = client.sinks.create({"name": "hook", "type": "webhook",
                                        "config": {"url": "https://hooks.example.com/trailgrep"}})
    return cli


def test_sinks_list_shows_each_destination(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("sinks", "list").out.startswith("No alert destination yet.")
    with session(cli) as client:
        sink = client.sinks.create({"name": "hook", "type": "webhook",
                                    "config": {"url": "https://hooks.example.com/trailgrep"}})
    row = cli.ok("sinks", "list").out.splitlines()[1].split()
    assert row[:5] == [sink["id"], "hook", "webhook", "yes", "healthy"]
    assert cli.ok("sinks", "list", "--json").json()["items"][0]["name"] == "hook"


def test_sinks_list_fails_with_the_servers_message(tmp_path):
    refused(denied_cli(tmp_path), "sinks", "list")


def test_sinks_test_reports_a_delivered_test_message(tmp_path):
    cli = sink_cli(tmp_path, {"delivered": True, "status": 200, "took_ms": 12, "attempts": 1,
                              "detail": "hook accepted the test message.", "fix": None})
    result = cli.ok("sinks", "test", cli.sink["id"])
    assert result.out == "hook accepted the test message. (12 ms)\n" and result.err == ""
    assert cli.calls == [cli.sink["id"]]
    assert cli.ok("sinks", "test", cli.sink["id"], "--json").json()["delivered"] is True


def test_sinks_test_fails_when_the_message_is_not_delivered(tmp_path):
    cli = sink_cli(tmp_path, {
        "delivered": False, "status": 403, "took_ms": 30, "attempts": 1,
        "detail": "The test message to hook was not delivered: HTTP 403.",
        "fix": "The destination rejected the credentials. Enter the secret again."})
    result = cli.run("sinks", "test", cli.sink["id"])
    one_error(result, 1, "The test message to hook was not delivered: HTTP 403.",
              "Enter the secret again.")
    assert result.out == ""
    shown = cli.run("sinks", "test", cli.sink["id"], "--json")
    assert shown.code == 1 and shown.json()["delivered"] is False

    unknown = cli.run("sinks", "test", "snk_nope")
    one_error(unknown, 1, "No such sink.", "/v1/sinks/snk_nope/test")
    one_error(cli.run("sinks", "test"), 2, "the following arguments are required: id")


def test_cases_metrics_counts_cases_and_how_long_they_took(tmp_path):
    cli = Cli(tmp_path)
    empty = cli.ok("cases", "metrics")
    assert "opened                            0\n" in empty.out
    with session(cli) as client:
        first = client.cases.create({"title": "Odd sign-ins", "severity": "high"})
        client.cases.create({"title": "A key in a public repository", "severity": "critical"})
        api = client.cases.metrics()
    assert api["opened"] == 2 and api["open_now"]["total"] == 2
    assert cli.ok("cases", "metrics", "--json").json() == api
    text = cli.ok("cases", "metrics").out
    assert "period                            2026-11-24T10:00:01Z to " \
           "2026-12-24T10:00:01Z\n" in text
    assert "opened                            2\n" in text
    assert "open now                          2\n" in text
    assert "open by severity                  critical 1, high 1\n" in text
    assert "time to resolve, median           -\n" in text

    cli.clock.now += 2 * 3600 + 5 * 60
    with session(cli) as client:
        client.cases.update(first["id"], status="resolved",
                            resolution="The sign-ins were a known travel pattern.")
        after = client.cases.metrics(start="all")
    assert after["resolved"] == 1 and after["time_to_resolve"]["median_seconds"] == 7500
    shown = cli.ok("cases", "metrics", "--start", "all").out
    assert "resolved                          1\n" in shown
    assert "time to resolve, median           2h 5m\n" in shown
    assert "open by severity                  critical 1\n" in shown
    assert "\nBy resolution\n" in shown
    assert cli.ok("cases", "metrics", "--start", "all", "--json").json() == after
    # A range before the cases were opened holds none of them.
    assert cli.ok("cases", "metrics", "--start", "-30d", "--end", "-7d", "--json").json()[
        "opened"] == 0


def test_cases_metrics_fails_for_a_bad_time_and_a_refusal(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("cases", "metrics", "--start", "last week"), 2,
              "--start: 'last week' is not a time")
    one_error(cli.run("cases", "metrics", "--end", "all"), 2, "--end: 'all' is not a time")
    backwards = cli.run("cases", "metrics", "--start", "-1d", "--end", "-2d")
    one_error(backwards, 2, "--start must be before --end")
    assert backwards.out == ""
    refused(denied_cli(tmp_path / "remote"), "cases", "metrics")
