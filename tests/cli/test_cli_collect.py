"""`sources`, `ingest`, `backfill`, `collect` and `connections`."""

import gzip
import json
import os

from cli_testlib import (API_URL, NOW, Cli, Terminal, denied_cli, one_error, refused,
                         session)

from trailgrep.engine import EngineError

TRAIL_KEY = ("AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/24/"
             "111122223333_CloudTrail_us-east-1_20261224T0900Z_abcdEFGH.json.gz")


def app_logs(cli, name="logs/app.jsonl", minutes=(10, 20, 30)):
    """A folder with one file of invented sign-in events, as JSON lines."""
    lines = [json.dumps({"timestamp": "2026-12-24T09:%02d:00Z" % minute, "msg": "sign-in",
                         "user": "alice@example.com", "src_ip": "203.0.113.%d" % minute})
             for minute in minutes]
    written(cli.write(name, "\n".join(lines) + "\n"))
    return str(cli.root / "logs")


def written(path, seconds_ago=1800):
    """Give a log file a modification time on the tests' clock. A backfill selects
    objects by when they were written, and the real time of the test run is not the
    time the tests pretend it is."""
    os.utime(str(path), (NOW - seconds_ago, NOW - seconds_ago))
    return path


def trail_logs(cli):
    """A folder laid out like a CloudTrail bucket, with one gzip file of two records."""
    records = [{"eventVersion": "1.08", "eventTime": "2026-12-24T09:0%d:00Z" % number,
                "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin",
                "awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.7",
                "recipientAccountId": "111122223333", "eventID": "event-%d" % number,
                "userIdentity": {"type": "IAMUser", "userName": "alice"}}
               for number in (1, 2)]
    path = cli.root / "trail" / TRAIL_KEY
    path.parent.mkdir(parents=True)
    path.write_bytes(gzip.compress(json.dumps({"Records": records}).encode("utf-8")))
    written(path)
    return str(cli.root / "trail")


def index_rule(cli, folder):
    """A storage account on a local folder and an index rule over it; returns the rule."""
    with session(cli) as client:
        account = client.storage_accounts.create({"name": "local logs", "type": "local",
                                                  "path": folder})
        return client.index_rules.create({
            "name": "app logs", "storage_account_id": account["id"], "index": "main",
            "source_type": "custom:json", "prefix": ""})


# --------------------------------------------------------------------------- sources


def test_sources_list_shows_the_built_in_source_types(tmp_path):
    cli = Cli(tmp_path)
    lines = cli.ok("sources", "list").out.splitlines()
    assert lines[0].split() == ["ID", "TITLE", "CATEGORY", "ARRIVES", "BY", "FORMAT"]
    ids = [line.split()[0] for line in lines[1:]]
    assert "aws:cloudtrail" in ids and "okta:system" in ids and len(ids) > 40
    identity = cli.ok("sources", "list", "--category", "identity", "--json").json()["items"]
    assert identity and all(item["category"] == "identity" for item in identity)
    assert "setup" not in identity[0]


def test_sources_list_refuses_an_unknown_category(tmp_path):
    result = Cli(tmp_path).run("sources", "list", "--category", "weather")
    one_error(result, 2, "--category must be one of:", "identity")
    assert result.out == ""


def test_sources_show_prints_the_setup_notes(tmp_path):
    cli = Cli(tmp_path)
    text = cli.ok("sources", "show", "okta:system").out
    assert "id           okta:system" in text and "arrives by   pull" in text
    assert "\nSetup\n" in text and "Security > API > Tokens" in text
    shown = cli.ok("sources", "show", "aws:cloudtrail", "--json").json()
    assert shown["format"] == "cloudtrail" and shown["setup"].strip()


def test_sources_show_fails_for_an_unknown_type_with_a_hint(tmp_path):
    result = Cli(tmp_path).run("sources", "show", "okta")
    one_error(result, 1, "No such source type: okta.", "Did you mean okta:system?",
              "trailgrep sources list")
    assert result.out == ""


def test_sources_need_no_data_directory(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("sources", "list")
    cli.ok("sources", "show", "aws:cloudtrail")
    assert not (tmp_path / "data").exists()


# ---------------------------------------------------------------------------- ingest


def test_ingest_reads_a_folder_creates_the_index_and_skips_what_is_done(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    first = cli.ok("ingest", folder, "--source", "custom:json", "--index", "app-logs")
    lines = first.out.splitlines()
    assert lines[0] == "Created the index app-logs."
    assert lines[1].startswith("Ingested 1 file, 3 events (") and " into app-logs in " in lines[1]
    assert [event["src_ip"] for event in cli.engine.events("app-logs")] == \
        ["203.0.113.10", "203.0.113.20", "203.0.113.30"]

    again = cli.ok("ingest", folder, "--source", "custom:json", "--index", "app-logs")
    assert again.out == ("Nothing new: the 1 matching files under %s were ingested before.\n"
                         % folder)
    assert len(cli.engine.events("app-logs")) == 3

    app_logs(cli, "logs/more.jsonl", minutes=(40,))
    more = cli.ok("ingest", folder, "--source", "custom:json", "--index", "app-logs", "--json")
    assert (more.json()["objects"], more.json()["events"], more.json()["index_created"]) == \
        (1, 1, False)
    found = cli.ok("query", "user=alice@example.com", "--start", "-2h", "--json").json()
    assert found["meta"]["matched"] == 4


def test_ingest_reads_one_file_and_a_cloudtrail_layout(tmp_path):
    cli = Cli(tmp_path)
    app_logs(cli)
    one = cli.ok("ingest", str(tmp_path / "logs" / "app.jsonl"), "--source", "custom:json",
                 "--index", "one-file", "--profile", "lean", "--workers", "2", "--json").json()
    assert (one["objects"], one["events"], one["failed"]) == (1, 3, 0)

    assert cli.engine.index_caps("one-file").profile == "lean"
    slim = cli.ok("ingest", str(tmp_path / "logs" / "app.jsonl"), "--source", "custom:json",
                  "--index", "slim-file", "--profile", "slim", "--json").json()
    assert (slim["objects"], slim["events"], slim["failed"], slim["index_created"]) == \
        (1, 3, 0, True)
    assert cli.engine.index_caps("slim-file").profile == "slim"
    assert len(cli.engine.events("slim-file")) == 3

    trail = trail_logs(cli)
    result = cli.ok("ingest", trail, "--source", "aws:cloudtrail", "--index", "cloudtrail")
    assert "Ingested 1 file, 2 events" in result.out
    names = [event["eventName"] for event in cli.engine.events("cloudtrail")]
    assert names == ["ConsoleLogin", "ConsoleLogin"]


def test_ingest_says_why_nothing_was_ingested(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    wrong = cli.ok("ingest", folder, "--source", "aws:cloudtrail", "--index", "cloudtrail")
    assert "none of the 1 files under %s has a name this source type expects" % folder \
        in wrong.out and "--all-files" in wrong.out
    (tmp_path / "empty").mkdir()
    empty = cli.ok("ingest", str(tmp_path / "empty"), "--source", "custom:json", "--index", "x")
    assert "Nothing was ingested: no file was found under" in empty.out


def test_ingest_watch_keeps_reading_new_files_until_interrupted(tmp_path):
    naps = []

    def nap(seconds):
        naps.append(seconds)
        if len(naps) == 1:
            app_logs(cli, "logs/later.jsonl", minutes=(45, 50))
        else:
            raise KeyboardInterrupt()

    cli = Cli(tmp_path, sleep=nap)
    folder = app_logs(cli)
    result = cli.ok("ingest", folder, "--source", "custom:json", "--index", "app-logs",
                    "--watch", "--interval", "2", "--json")
    assert naps == [2.0, 2.0]
    assert (result.json()["objects"], result.json()["events"]) == (2, 5)
    assert len(cli.engine.events("app-logs")) == 5


def test_ingest_refuses_a_missing_path_and_an_unknown_source_type(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    missing = cli.run("ingest", str(tmp_path / "nope"), "--source", "custom:json", "--index", "x")
    one_error(missing, 2, "No such file or folder:", "s3://bucket/prefix")
    unknown = cli.run("ingest", folder, "--source", "custom:xml", "--index", "x")
    one_error(unknown, 2, "--source: no such source type custom:xml", "trailgrep sources list")
    one_error(cli.run("ingest", folder, "--index", "x"), 2,
              "the following arguments are required: --source")
    one_error(cli.run("ingest", folder, "--source", "custom:json", "--index", "x",
                      "--workers", "0"), 2, "--workers must be 1 or more")
    one_error(cli.run("ingest", "ftp://files.example.com/logs", "--source", "custom:json",
                      "--index", "x"), 2, "ftp")
    through_a_server = cli.run("ingest", folder, "--source", "custom:json", "--index", "x",
                               "--api-url", API_URL)
    one_error(through_a_server, 2, "`trailgrep ingest` works on a data directory",
              "without --api-url")
    assert not cli.engine.index_exists("x")


def test_ingest_fails_when_the_engine_cannot_be_reached(tmp_path):
    class Down(object):
        def index_exists(self, name):
            raise EngineError("connection refused")

    cli = Cli(tmp_path, engine_factory=lambda url: Down())
    result = cli.run("ingest", app_logs(cli), "--source", "custom:json", "--index", "x",
                     "--engine", "quickwit", "--engine-url", "http://127.0.0.1:7999")
    one_error(result, 1, "The search engine at http://127.0.0.1:7999 cannot be reached",
              "connection refused", "--engine-url")
    assert result.out == ""


# -------------------------------------------------------------------------- backfill


def test_backfill_start_status_and_collect_run(tmp_path):
    cli = Cli(tmp_path)
    rule = index_rule(cli, app_logs(cli))
    started = cli.ok("backfill", "start", "--rule", rule["id"], "--from", "-30d", "--to", "now")
    assert "status      pending" in started.out
    assert "from        2026-11-24T10:00:00Z" in started.out
    assert "to          2026-12-24T10:00:00Z" in started.out
    assert started.err.startswith("note: The backfill waits for a server")

    listed = cli.ok("backfill", "status", "--json").json()["items"]
    assert [(item["index_rule_id"], item["status"]) for item in listed] == \
        [(rule["id"], "pending")]
    ident = listed[0]["id"]
    assert ident in cli.ok("backfill", "status").out

    ran = cli.ok("collect", "run")
    assert ran.out.startswith("Ran 0 connections and 1 backfill; skipped 0 connections")
    done = cli.ok("backfill", "status", ident)
    assert "status      done" in done.out and "events      3" in done.out
    assert "objects     1 done, 0 failed, 1 in all" in done.out
    assert cli.ok("backfill", "status", ident, "--json").json()["progress"]["percent"] == 100
    assert len(cli.engine.events("main")) == 9


def test_backfill_start_fails_for_an_unknown_rule_and_a_bad_range(tmp_path):
    cli = Cli(tmp_path)
    unknown = cli.run("backfill", "start", "--rule", "ir_nope", "--from", "-30d", "--to", "now")
    one_error(unknown, 1, "There is no index rule with the id ir_nope")
    assert unknown.out == ""
    one_error(cli.run("backfill", "start", "--rule", "x", "--from", "now", "--to", "-1d"), 2,
              "--from must be before --to")
    one_error(cli.run("backfill", "start", "--rule", "x", "--from", "last week"), 2,
              "--from: 'last week' is not a time")
    one_error(cli.run("backfill", "start"), 2, "the following arguments are required: --rule")


def test_backfill_status_fails_for_an_unknown_id_and_a_refusing_server(tmp_path):
    result = Cli(tmp_path).run("backfill", "status", "bf_nope")
    one_error(result, 1, "bf_nope")
    assert result.out == ""
    refused(denied_cli(tmp_path / "remote"), "backfill", "status")


def test_backfill_cancel(tmp_path):
    cli = Cli(tmp_path)
    rule = index_rule(cli, app_logs(cli))
    ident = cli.ok("backfill", "start", "--rule", rule["id"], "--json").json()["id"]
    assert cli.ok("backfill", "cancel", ident).out == "Cancelled the backfill %s.\n" % ident
    assert cli.ok("backfill", "status", ident, "--json").json()["status"] == "cancelled"
    one_error(cli.run("backfill", "cancel", "bf_nope"), 1, "bf_nope")


# --------------------------------------------------------------------------- collect


def test_collect_run_with_nothing_due_and_for_one_rule(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("collect", "run", "--json").json() == {"ran": 0, "skipped": 0,
                                                         "detections": 0, "backfills": 0}
    with session(cli) as client:
        made = client.connections.create({"source_type": "custom:json", "method": "push",
                                          "name": "App logs"})
    result = cli.ok("collect", "run", "--rule", made["collect_rule_id"], "--json").json()
    assert result["ran"] + result["skipped"] == 1


def test_collect_run_fails_for_an_unknown_rule_and_through_a_server(tmp_path):
    cli = Cli(tmp_path)
    unknown = cli.run("collect", "run", "--rule", "cr_nope")
    one_error(unknown, 1, "No connection uses the rule cr_nope", "trailgrep connections list")
    assert unknown.out == ""
    remote = cli.run("collect", "run", "--api-url", API_URL)
    one_error(remote, 2, "`trailgrep collect run` works on a data directory", "--api-url")


# ----------------------------------------------------------------------- connections


def test_connections_list_show_test_pause_resume(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("connections", "list").out.startswith("No connection yet.")
    with session(cli) as client:
        ident = client.connections.create({"source_type": "custom:json", "method": "push",
                                           "name": "App logs"})["id"]
    row = cli.ok("connections", "list").out.splitlines()[1].split()
    assert row[0] == ident and row[3:7] == ["custom:json", "push", "active", "waiting"]
    assert cli.ok("connections", "list", "--source-type", "okta:system", "--json") \
        .json()["items"] == []
    shown = cli.ok("connections", "show", ident)
    assert "name         App logs" in shown.out and "status       waiting" in shown.out
    assert cli.ok("connections", "show", ident, "--json").json()["health"]["status"] == "waiting"
    assert "Create the endpoint" in cli.ok("connections", "test", ident).out
    assert cli.ok("connections", "pause", ident).out == "Paused the connection %s.\n" % ident
    assert cli.ok("connections", "show", ident, "--json").json()["state"] == "paused"
    assert cli.ok("connections", "resume", ident).out == "Resumed the connection %s.\n" % ident
    assert cli.ok("connections", "show", ident, "--json").json()["state"] == "active"


def pushed_with_bad_records(cli):
    """A push connection that was sent one good event and two it cannot use. Nothing
    leaves the process: the receiver is a route of the same app."""
    with session(cli) as client:
        made = client.connections.create({"source_type": "custom:json", "method": "push",
                                          "name": "App logs"})
        sent = client.push(made["receiver"]["id"], [{"msg": "fine"}, [1, 2], {}],
                           made["receiver"]["token"])
        assert (sent["accepted"], sent["rejected"]) == (1, 2)
    return made["id"]


def test_connections_rejects_shows_what_a_connection_could_not_use(tmp_path):
    cli = Cli(tmp_path)
    with session(cli) as client:
        quiet = client.connections.create({"source_type": "custom:json", "method": "push",
                                           "name": "Quiet"})["id"]
    assert cli.ok("connections", "rejects", quiet).out == \
        "The connection %s has no rejected record in the last seven days.\n" % quiet
    ident = pushed_with_bad_records(cli)
    shown = cli.ok("connections", "rejects", ident)
    lines = shown.out.splitlines()
    assert lines[0].split() == ["AT", "REASON", "COUNT", "WHERE", "LINE", "TEXT"]
    assert [line.split()[1] for line in lines[1:]] == ["empty_object", "not_an_object"]
    assert lines[1].split()[-1] == "{}" and lines[2].split()[-1] == "[1,2]"
    assert shown.err == ""
    listed = cli.ok("connections", "rejects", ident, "--json").json()
    assert listed["total"] == 2 and listed["items"][0]["reason"] == "empty_object"
    # One reason, and a page that is shorter than what is kept says so.
    only = cli.ok("connections", "rejects", ident, "--reason", "not_an_object")
    assert len(only.out.splitlines()) == 2
    cut = cli.ok("connections", "rejects", ident, "--limit", "1")
    assert len(cut.out.splitlines()) == 2
    assert cut.err == ("note: Showing the newest 1 of 2 entries. Raise --limit, or narrow "
                       "with --reason.\n")
    assert cli.ok("connections", "rejects", ident, "--reason", "invalid_json").out == (
        "The connection %s has no rejected record with the reason invalid_json in the "
        "last seven days.\n" % ident)


def test_connections_rejects_clear_asks_for_the_name_first(tmp_path):
    cli = Cli(tmp_path)
    ident = pushed_with_bad_records(cli)
    one_error(cli.run("connections", "rejects", ident, "--clear"), 2,
              "--clear drops the kept rejected records of App logs", "Pass --yes")
    wrong = cli.run("connections", "rejects", ident, "--clear", stdin=Terminal("app logs\n"))
    assert wrong.code == 1
    assert wrong.err.endswith("trailgrep: Nothing was cleared: the name did not match.\n")
    assert cli.ok("connections", "rejects", ident, "--json").json()["total"] == 2
    typed = cli.ok("connections", "rejects", ident, "--clear", stdin=Terminal("App logs\n"))
    assert typed.out == "Cleared 2 rejected records of App logs.\n"
    assert cli.ok("connections", "rejects", ident, "--json").json()["total"] == 0
    assert cli.ok("connections", "rejects", ident, "--clear", "--yes").out == \
        "Cleared 0 rejected records of App logs.\n"


def test_connections_rejects_refuses_bad_options_and_an_unknown_connection(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("connections", "rejects", "con_x", "--limit", "0"), 2,
              "--limit must be from 1 to 500")
    one_error(cli.run("connections", "rejects", "con_x", "--clear", "--reason", "invalid_json"),
              2, "Leave out --reason")
    missing = cli.run("connections", "rejects", "con_nope")
    assert missing.code == 1 and len(missing.error_lines) == 1 and missing.out == ""
    with session(cli) as client:
        ident = client.connections.create({"source_type": "custom:json", "method": "push",
                                           "name": "App logs"})["id"]
    one_error(cli.run("connections", "rejects", ident, "--reason", "nonsense"), 1, "reason")
    refused(denied_cli(tmp_path / "denied"), "connections", "rejects", "con_x")


def test_connections_fail_for_an_unknown_id(tmp_path):
    cli = Cli(tmp_path)
    for command in ("show", "test", "pause", "resume"):
        result = cli.run("connections", command, "con_nope")
        one_error(result, 1, "con_nope")
        assert result.out == ""
    refused(denied_cli(tmp_path / "remote"), "connections", "list")


# ------------------------------------------------------- sources show against a server


def test_sources_show_asks_the_server_for_its_catalogue_entry(tmp_path):
    from cli_testlib import Scripted
    entry = {"id": "aws:cloudtrail", "title": "AWS CloudTrail", "vendor": "AWS",
             "category": "cloud", "connection": "s3", "about": "API activity of an account.",
             "methods": [
                 {"method": "s3", "label": "S3 bucket", "setup_minutes": 10, "available": True,
                  "fields": [{"name": "bucket", "required": True},
                             {"name": "prefix", "required": False}]},
                 {"method": "push", "label": "HTTP push", "setup_minutes": 5,
                  "available": False, "unavailable_reason": "not on this plan",
                  "fields": []}]}
    transport = Scripted((200, entry))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    shown = cli.ok("sources", "show", "aws:cloudtrail", "--api-url", API_URL, "--api-key",
                   "tgk_test", data_dir=False)
    assert [(call["method"], call["path"]) for call in transport.calls] == \
        [("GET", "/v1/sources/aws%3Acloudtrail")]
    assert "id          aws:cloudtrail\n" in shown.out and "vendor      AWS\n" in shown.out
    assert "\nWays to connect\n" in shown.out
    table = [line.split() for line in shown.out.splitlines() if line.startswith(("s3 ", "push "))]
    assert table[0][:1] == ["s3"] and "10" in table[0] and "bucket" in table[0]
    assert table[1][:1] == ["push"] and "plan" in table[1]
    assert cli.ok("sources", "show", "aws:cloudtrail", "--json", "--api-url", API_URL,
                  "--api-key", "tgk_test", data_dir=False).json() == entry


def test_sources_show_against_a_server_fails_with_its_message(tmp_path):
    from cli_testlib import Scripted
    transport = Scripted((404, {"error": {"code": "not_found",
                                          "message": "No source type has the id okta."}}))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    missing = cli.run("sources", "show", "okta", "--api-url", API_URL, "--api-key", "tgk_test",
                      data_dir=False)
    one_error(missing, 1, "No source type has the id okta.")
    assert missing.out == ""
    refused(denied_cli(tmp_path / "denied"), "sources", "show", "aws:cloudtrail")
