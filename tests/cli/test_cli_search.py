"""`index`, `query`, `fields` and `export`."""

import csv
import io
import json
import os

from cli_testlib import Cli, Terminal, denied_cli, one_error, refused

# ----------------------------------------------------------------------------- index


def test_index_list_shows_each_index(tmp_path):
    cli = Cli(tmp_path)
    lines = cli.ok("index", "list").out.splitlines()
    assert lines[0].split() == ["NAME", "EVENTS", "SIZE", "PROFILE", "RETENTION", "EARLIEST",
                                "LATEST"]
    assert lines[1].split() == ["main", "6", "-", "full", "-", "2026-12-24T09:54:00Z",
                                "2026-12-24T09:59:00Z"]
    items = cli.ok("index", "list", "--json").json()["items"]
    assert [(item["name"], item["events"]) for item in items] == [("main", 6)]


def test_index_list_fails_with_the_servers_message(tmp_path):
    refused(denied_cli(tmp_path), "index", "list")


def test_index_create_makes_the_index_with_its_profile(tmp_path):
    cli = Cli(tmp_path)
    made = cli.ok("index", "create", "cloudtrail", "--profile", "lean", "--retention-days",
                  "30", "--description", "AWS API activity")
    assert made.out == "Created the index cloudtrail (profile lean).\n"
    assert cli.engine.index_exists("cloudtrail")
    shown = cli.ok("index", "describe", "cloudtrail", "--json").json()
    assert (shown["profile"], shown["retention_days"], shown["description"]) == \
        ("lean", 30, "AWS API activity")


def test_index_create_offers_every_index_profile(tmp_path):
    from trailgrep.cli.commands import account, collect, node, search
    from trailgrep.engine import PROFILES
    # The commands that take --profile list the profiles of the engine, in its order.
    for module in (search, collect, account, node):
        assert module.PROFILES == tuple(PROFILES) == ("full", "lean", "compact", "slim")
    cli = Cli(tmp_path)
    for profile in PROFILES:
        made = cli.ok("index", "create", "made-%s" % profile, "--profile", profile)
        assert made.out == "Created the index made-%s (profile %s).\n" % (profile, profile)
        assert cli.engine.index_caps("made-%s" % profile).profile == profile
    assert cli.engine.index_caps("made-slim").columns == ("ecs",)
    assert cli.ok("index", "describe", "made-slim", "--json").json()["profile"] == "slim"
    listed = cli.ok("index", "list", "--json").json()["items"]
    assert dict((item["name"], item["profile"]) for item in listed)["made-slim"] == "slim"
    for command in (("index", "create", "--help"), ("ingest", "--help"),
                    ("usage", "quote", "--help")):
        assert "{full,lean,compact,slim}" in cli.ok(*command).out, command


def test_index_create_fails_for_a_taken_name_and_a_bad_value(tmp_path):
    cli = Cli(tmp_path)
    taken = cli.run("index", "create", "main")
    one_error(taken, 1, "main")
    assert taken.out == ""
    one_error(cli.run("index", "create", "x", "--retention-days", "0"), 2,
              "--retention-days must be 1 or more")
    one_error(cli.run("index", "create", "x", "--profile", "huge"), 2, "invalid choice: 'huge'")
    one_error(cli.run("index", "create"), 2, "the following arguments are required: name")


def test_index_describe_shows_one_index(tmp_path):
    cli = Cli(tmp_path)
    text = cli.ok("index", "describe", "main").out
    assert "name          main" in text
    assert "events        6" in text
    assert "retention     kept for ever" in text
    assert "latest        2026-12-24T09:59:00Z" in text
    # The legal hold is a word, and says who placed it when there is one.
    assert "legal hold    no\n" in text
    cli.ok("index", "hold", "main", "--reason", "Matter 42")
    assert "legal hold    yes, since 2026-12-24T10:00:00Z, by system\n" in \
        cli.ok("index", "describe", "main").out


def test_index_describe_fails_for_an_unknown_index(tmp_path):
    result = Cli(tmp_path).run("index", "describe", "nope")
    one_error(result, 1, "nope")
    assert result.out == ""


def test_index_delete_needs_yes_or_the_typed_name(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("index", "create", "scratch")
    refused_ = cli.run("index", "delete", "scratch")
    one_error(refused_, 2, "cannot be undone", "Pass --yes")
    assert cli.engine.index_exists("scratch")

    wrong = cli.run("index", "delete", "scratch", stdin=Terminal("scrach\n"))
    assert wrong.code == 1 and cli.engine.index_exists("scratch")
    assert wrong.err.endswith("trailgrep: Nothing was deleted: the name did not match.\n")

    typed = cli.ok("index", "delete", "scratch", stdin=Terminal("scratch\n"))
    assert typed.out == "Deleted the index scratch.\n"
    assert "Type the index name to confirm:" in typed.err
    assert not cli.engine.index_exists("scratch")

    cli.ok("index", "create", "scratch")
    assert cli.ok("index", "delete", "scratch", "--yes").out == "Deleted the index scratch.\n"
    assert not cli.engine.index_exists("scratch")


def test_index_delete_fails_for_an_unknown_index(tmp_path):
    result = Cli(tmp_path).run("index", "delete", "nope", "--yes")
    one_error(result, 1, "nope")


# ----------------------------------------------------------------------------- query


def test_query_prints_a_table_and_a_summary(tmp_path):
    cli = Cli(tmp_path)
    result = cli.ok("query", "team=a")
    lines = result.out.splitlines()
    assert lines[0].split() == ["_TIME", "_TYPE", "MSG", "TEAM", "SRC_IP", "_INDEX"]
    assert lines[1].split()[:6] == ["2026-12-24T09:59:00Z", "custom:json", "hello", "0", "a",
                                    "198.51.100.10"]
    assert len(lines[1].split()) == 7, "the index the event came from is the last column"
    assert len(lines) == 5
    assert lines[-1].startswith("3 events, 3 matched, 3 scanned, ")
    assert result.err == ""


def test_query_takes_the_time_range_and_the_limit(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("query", "team=a", "--start", "-3m").out.splitlines()[-1].startswith("2 events")
    assert cli.ok("query", "*", "--start", "2026-12-24T09:54:30Z", "--end",
                  "2026-12-24T09:56:30Z").out.splitlines()[-1].startswith("2 events")
    assert cli.ok("query", "*", "--start", "-1h", "--end", "now", "--limit", "4") \
        .out.splitlines()[-1].startswith("4 events")
    assert cli.ok("query", "*", "--start", str(1798106400 - 150)).out.splitlines()[-1] \
        .startswith("2 events")


def test_query_formats_json_and_csv(tmp_path):
    cli = Cli(tmp_path)
    table = cli.ok("query", "* | stats count() by team", "--format", "csv")
    assert list(csv.reader(io.StringIO(table.out))) == [["team", "count"], ["a", "3"], ["b", "3"]]
    events = list(csv.DictReader(io.StringIO(cli.ok("query", "team=b", "--format", "csv").out)))
    assert [row["src_ip"] for row in events] == ["198.51.100.11", "198.51.100.13",
                                                 "198.51.100.15"]
    for argv in (["--format", "json"], ["--json"]):
        shown = cli.ok("query", "* | stats count() by team", *argv).json()
        assert shown["columns"] == ["team", "count"] and shown["rows"] == [["a", 3], ["b", 3]]
    assert [event["team"] for event in cli.ok("query", "team=a", "--json").json()["events"]] \
        == ["a", "a", "a"]
    stats = cli.ok("query", "* | stats count() by team").out.splitlines()
    assert stats[0].split() == ["TEAM", "COUNT"] and stats[-1].startswith("2 rows")


def test_query_reads_the_text_from_standard_input(tmp_path):
    cli = Cli(tmp_path)
    assert cli.ok("query", "-", stdin="team=b\n").out.splitlines()[-1].startswith("3 events")
    one_error(cli.run("query", "-", stdin="  \n"), 2, "Write a query to run")


def test_query_fails_with_the_position_of_the_mistake(tmp_path):
    cli = Cli(tmp_path)
    result = cli.run("query", "team=a |")
    one_error(result, 1, "expected a stage name after `|`", "(at character 8)")
    assert result.out == ""
    assert json.loads(cli.run("query", "team=a", "--json").out)["meta"]["matched"] == 3


def test_query_refuses_bad_times_and_formats(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("query", "*", "--start", "yesterday"), 2,
              "--start: 'yesterday' is not a time")
    one_error(cli.run("query", "*", "--start", "now", "--end", "-1h"), 2, "--start is after --end")
    one_error(cli.run("query", "*", "--format", "xml"), 2, "invalid choice: 'xml'")
    one_error(cli.run("query", "*", "--limit", "-1"), 2, "--limit must be 0 or more")
    one_error(cli.run("query"), 2, "the following arguments are required: query")


# ----------------------------------------------------------------------------- fields


def test_fields_lists_the_most_common_fields(tmp_path):
    cli = Cli(tmp_path)
    lines = cli.ok("fields", "main").out.splitlines()
    assert lines[0].split() == ["FIELD", "TYPE", "COVERAGE", "DISTINCT", "TOP", "VALUES"]
    team = [line for line in lines if line.startswith("team ")][0]
    assert team.split(None, 4) == ["team", "string", "100%", "2", "a (3), b (3)"]
    assert lines[-1] == "5 fields from a sample of 6 events."
    shown = cli.ok("fields", "main", "--start", "-3m", "--json").json()
    assert shown["sample"] == 3
    assert "team" in [field["name"] for field in shown["fields"]]
    empty = cli.ok("fields", "main", "--start", "-10s").out
    assert empty.startswith("No event in the index main in this time range.")


def test_fields_fails_for_an_unknown_index(tmp_path):
    cli = Cli(tmp_path)
    result = cli.run("fields", "nope")
    one_error(result, 1, "nope")
    assert result.out == ""
    one_error(cli.run("fields"), 2, "the following arguments are required: index")
    one_error(cli.run("fields", "main", "--start", "soon"), 2, "--start: 'soon' is not a time")


# ----------------------------------------------------------------------------- export


def test_export_writes_csv_and_json_lines(tmp_path):
    cli = Cli(tmp_path)
    target = str(tmp_path / "team-a.csv")
    result = cli.ok("export", "team=a", "--out", target)
    assert result.out.startswith("Wrote 3 rows (") and result.out.endswith(" to %s.\n" % target)
    with open(target, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert [row["team"] for row in rows] == ["a", "a", "a"]
    assert not os.path.exists(target + ".part")

    lines = str(tmp_path / "team-b.jsonl")
    shown = cli.ok("export", "team=b", "--out", lines, "--fields", "team,src_ip", "--json").json()
    assert shown["rows"] == 3 and shown["format"] == "jsonl" and shown["path"] == lines
    with open(lines, encoding="utf-8") as handle:
        events = [json.loads(line) for line in handle]
    assert events[0] == {"team": "b", "src_ip": "198.51.100.11"}

    piped = cli.ok("export", "team=a", "--out", "-", "--format", "jsonl", "--limit", "2")
    assert len(piped.out.splitlines()) == 2


def test_export_fails_without_writing_a_file(tmp_path):
    cli = Cli(tmp_path)
    target = str(tmp_path / "out.csv")
    bad = cli.run("export", "team=a |", "--out", target)
    one_error(bad, 1, "expected a stage name")
    assert not os.path.exists(target) and not os.path.exists(target + ".part")
    one_error(cli.run("export", "*", "--out", str(tmp_path / "missing" / "out.csv")), 2,
              "--out: the folder", "does not exist")
    one_error(cli.run("export", "*"), 2, "the following arguments are required: --out")
    one_error(cli.run("export", "*", "--out", target, "--limit", "0"), 2,
              "--limit must be 1 or more")


# --------------------------------------------- indexes, all of time, and what was cut off


class Answers(object):
    """A server that answers every request with one body and the given headers."""

    def __init__(self, body, **headers):
        self.body, self.headers, self.calls = body, headers, []

    def __call__(self, method, path, query, body, headers):
        self.calls.append({"method": method, "path": path, "query": query, "body": body})
        data = self.body if isinstance(self.body, bytes) else json.dumps(self.body).encode()
        return 200, dict({"content-type": "application/json"}, **self.headers), data


REMOTE = ["--api-url", "https://trailgrep.example.com", "--api-key", "tgk_test"]


def test_query_names_the_indexes_to_search(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("index", "create", "other")
    cli.engine.add("other", [{"_time": "2026-12-24T09:58:30Z", "_type": "custom:json",
                              "team": "a", "msg": "from the other index"}])
    both = cli.ok("query", "team=a").out.splitlines()
    assert both[-1].startswith("4 events") and both[-1].endswith("searched main, other")
    one = cli.ok("query", "team=a", "--index", "other").out.splitlines()
    assert one[-1].startswith("1 event, ") and one[-1].endswith("searched other")
    for argv in (["--index", "main,other"], ["--index", "main", "--index", "other"],
                 ["--index", "*"]):
        shown = cli.ok("query", "team=a", "--json", *argv).json()
        assert shown["meta"]["indexes"] == ["main", "other"] and len(shown["events"]) == 4

    server = Answers({"events": [], "meta": {}})
    remote = Cli(tmp_path / "remote", transport_factory=lambda url: server)
    remote.ok("query", "team=a", "--index", "main,other", "--index", "logs-*", *REMOTE,
              data_dir=False)
    assert server.calls[0]["body"]["index"] == ["main", "other", "logs-*"]
    remote.ok("query", "team=a", *REMOTE, data_dir=False)
    assert "index" not in server.calls[1]["body"]


def test_query_fails_for_an_index_that_does_not_exist(tmp_path):
    cli = Cli(tmp_path)
    missing = cli.run("query", "team=a", "--index", "main,nosuch")
    one_error(missing, 1, "There is no index named nosuch.")
    assert missing.out == ""


def test_query_searches_all_of_time_and_takes_weeks_and_years(tmp_path):
    cli = Cli(tmp_path)
    cli.engine.add("main", [{"_time": "2025-06-01T00:00:00Z", "_type": "custom:json",
                             "team": "a", "msg": "long ago"}])
    assert cli.ok("query", "team=a").out.splitlines()[-1].startswith("3 events")
    assert cli.ok("query", "team=a", "--start", "all").out.splitlines()[-1] \
        .startswith("4 events")
    assert cli.ok("query", "team=a", "--start", "-1y").out.splitlines()[-1] \
        .startswith("3 events")
    assert cli.ok("query", "team=a", "--start", "-2y").out.splitlines()[-1] \
        .startswith("4 events")
    assert cli.ok("query", "team=a", "--start", "-2w", "--end", "-1w").out.splitlines()[-1] \
        .startswith("0 events")

    server = Answers({"events": [], "meta": {}})
    remote = Cli(tmp_path / "remote", transport_factory=lambda url: server)
    remote.ok("query", "*", "--start", "all", *REMOTE, data_dir=False)
    remote.ok("query", "*", "--start", "-1w", "--end", "-1d", *REMOTE, data_dir=False)
    assert server.calls[0]["body"]["start"] == "all"
    assert server.calls[1]["body"]["start"] == "2026-12-17T10:00:00Z"
    assert server.calls[1]["body"]["end"] == "2026-12-23T10:00:00Z"


def test_query_refuses_all_as_an_end_and_an_unknown_unit(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run("query", "*", "--end", "all"), 2, "--end: 'all' is not a time")
    one_error(cli.run("query", "*", "--start", "-3q"), 2, "--start: '-3q' is not a time",
              "-2w, -1y")


def test_query_says_when_there_is_more_than_it_shows(tmp_path):
    cli = Cli(tmp_path)
    cut = cli.ok("query", "*", "--limit", "2")
    assert ", more not shown" in cut.out.splitlines()[-1]
    assert "note: Only the first 2 events are shown" in cut.err
    assert cli.ok("query", "*", "--limit", "2", "--json").json()["meta"]["more"] is True
    whole = cli.ok("query", "*")
    assert "more not shown" not in whole.out and whole.err == ""


def test_export_says_when_the_file_is_cut(tmp_path):
    cli = Cli(tmp_path)
    target = str(tmp_path / "cut.csv")
    cut = cli.ok("export", "team=a", "--out", target, "--limit", "2", "--json")
    assert cut.json()["more"] is True and cut.json()["rows"] == 2
    assert "Only the first 2 events are in the file" in cut.json()["note"]
    assert "note: Only the first 2 events are in the file" in cut.err
    whole = cli.ok("export", "team=a", "--out", target, "--index", "main", "--start", "all",
                   "--json")
    assert whole.json()["more"] is False and whole.json()["note"] is None
    assert whole.err == ""


def test_export_reads_what_the_server_says_about_the_file(tmp_path):
    rows = b"team\na\na\n"
    server = Answers(rows, **{"x-trailgrep-more": "true", "x-trailgrep-row-cap": "2",
                              "x-trailgrep-note": "Only the first 2 rows are in the file."})
    cli = Cli(tmp_path, transport_factory=lambda url: server)
    target = str(tmp_path / "remote.csv")
    shown = cli.ok("export", "team=a", "--out", target, "--index", "main", "--start", "all",
                   *REMOTE, data_dir=False)
    assert shown.out.startswith("Wrote 2 rows (")
    assert shown.err == "note: Only the first 2 rows are in the file.\n"
    assert server.calls[0]["body"]["index"] == ["main"]
    assert server.calls[0]["body"]["start"] == "all"

    unsaid = Answers(rows, **{"x-trailgrep-more": "true"})
    cut = Cli(tmp_path / "cut", transport_factory=lambda url: unsaid)
    assert "note: The file is cut: there are more rows than it holds." in cut.ok(
        "export", "team=a", "--out", target, *REMOTE, data_dir=False).err
    unknown = Answers(rows, **{"x-trailgrep-more": "unknown"})
    quiet = Cli(tmp_path / "quiet", transport_factory=lambda url: unknown)
    result = quiet.ok("export", "team=a", "--out", target, "--json", *REMOTE, data_dir=False)
    assert result.json()["more"] is None and result.err == ""


def test_export_fails_for_an_index_that_does_not_exist(tmp_path):
    cli = Cli(tmp_path)
    target = str(tmp_path / "none.csv")
    one_error(cli.run("export", "team=a", "--out", target, "--index", "nosuch"), 1,
              "There is no index named nosuch.")
    assert not os.path.exists(target)
