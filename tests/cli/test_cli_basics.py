"""The command line as a whole: options, exit status, error lines, output formats."""

import json
import os
import subprocess
import sys

import pytest
from cli_testlib import API_URL, REPO, Cli, Scripted, one_error

from trailgrep.cli import parser as cli_parser
from trailgrep.cli import times
from trailgrep.cli.errors import UsageError
from trailgrep.cli.output import cell, human_bytes, record, table, to_csv

SPEC_COMMANDS = [
    "serve", "doctor", "demo", "sources list", "sources show", "index list", "index create",
    "index describe", "index delete", "ingest", "backfill start", "backfill status",
    "collect run", "query", "fields", "rules validate", "rules test", "rules list",
    "rules sync", "rules enable", "rules disable", "rules import-sigma", "rules backtest",
    "alerts list", "alerts show", "sinks list", "sinks test", "lookup put", "lookup list",
    "lookup rm", "keys create", "keys list", "keys revoke", "users list", "users create",
    "users set-role", "mcp", "bench", "version",
]
ADDED_COMMANDS = [
    "status", "config show", "connections list", "connections show", "connections test",
    "connections pause", "connections resume", "cases list", "cases show", "packs list",
    "packs install", "export", "completion", "backfill cancel",
    "backup", "restore",        # src/trailgrep/cli/commands/backup.py; docs/spec/cli.md section 3
    "rules backtest-all", "cases metrics", "usage quote", "auth password", "auth sessions",
    "auth mfa status", "auth mfa disable", "auth mfa recovery-codes", "auth mfa reset",
    "index retention", "index hold", "index release", "index holds", "index delete-events",
    "index deletions", "usage budget show", "usage budget set", "usage budget clear",
    "tail", "admin rotate-secrets", "admin acknowledge-restore", "config export",
    "config diff", "config apply",
    "engine compact",
    "connections rejects", "intake endpoints", "intake listeners list",
    "intake listeners add", "intake listeners enable", "intake listeners disable",
    "intake listeners remove",
    "feeds list", "feeds show", "feeds add", "feeds refresh", "feeds test", "feeds remove",
    "engine show", "engine move",   # src/trailgrep/cli/commands/engine.py
    "engine verify",                # inspect the live view without changing it
    "engine repair",                # the same file: an index that lost a segment or its record
    "node search", "node ingest", "node status",    # src/trailgrep/cli/commands/node.py
]


def leaves():
    tree = cli_parser.build_parser()
    return {" ".join(path): command for path, command, _ in cli_parser.walk(tree)
            if path and not cli_parser.is_group(command)}


def test_every_command_of_the_spec_exists_and_nothing_is_unlisted():
    assert sorted(leaves()) == sorted(SPEC_COMMANDS + ADDED_COMMANDS)


def test_the_spec_table_names_only_commands_that_exist():
    with open(os.path.join(REPO, "docs", "spec", "cli.md"), encoding="utf-8") as handle:
        rows = [line for line in handle if line.startswith("| `trailgrep ")]
    assert len(rows) == 23
    known = set(leaves()) | {" ".join(path) for path, _, _ in
                             cli_parser.walk(cli_parser.build_parser()) if path}
    for row in rows:
        first = row.split("`")[1].replace("\\|", "|").split()
        assert first[1] in known, row


@pytest.mark.parametrize("name", SPEC_COMMANDS + ADDED_COMMANDS)
def test_every_command_has_help_and_takes_the_global_options(name, tmp_path):
    cli = Cli(tmp_path)
    result = cli.run(*(name.split() + ["--help"]))
    assert result.code == 0 and result.err == ""
    assert result.out.startswith("usage: trailgrep %s" % name)
    for option in ("--data-dir", "--engine-url", "--api-url", "--api-key", "--json", "--debug"):
        assert option in result.out


def test_version_prints_the_version(tmp_path):
    import trailgrep
    cli = Cli(tmp_path)
    assert cli.ok("version").out == "trailgrep %s\n" % trailgrep.__version__
    assert cli.ok("version", "--json").json()["version"] == trailgrep.__version__
    assert cli.ok("--json", "version").json()["version"] == trailgrep.__version__


def test_version_with_an_extra_word_is_a_usage_error(tmp_path):
    result = Cli(tmp_path).run("version", "now")
    one_error(result, 2, "unrecognized arguments: now", "trailgrep version --help")
    assert result.out == ""


def test_the_module_runs_as_a_program():
    env = dict(os.environ, PYTHONPATH=os.path.join(REPO, "src"))
    done = subprocess.run([sys.executable, "-m", "trailgrep", "version"], env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    assert done.returncode == 0
    assert done.stdout.decode().startswith("trailgrep ")
    bad = subprocess.run([sys.executable, "-m", "trailgrep", "nope"], env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    assert bad.returncode == 2
    assert bad.stderr.decode().startswith("trailgrep: ")


def test_no_command_and_an_unknown_command_are_usage_errors(tmp_path):
    cli = Cli(tmp_path)
    one_error(cli.run(data_dir=False), 2, "the following arguments are required")
    one_error(cli.run("nope"), 2, "invalid choice: 'nope'")
    one_error(cli.run("rules"), 2, "the following arguments are required")
    one_error(cli.run("index", "list", "--nope"), 2, "unrecognized arguments: --nope")


def test_help_goes_to_standard_output_with_status_zero(tmp_path):
    result = Cli(tmp_path).run("--help", data_dir=False)
    assert result.code == 0 and result.err == ""
    assert "Exit status: 0 success, 1 failure, 2 bad usage, 3 validation" in result.out
    for name in ("serve", "doctor", "query", "rules", "version"):
        assert "\n    %s" % name in result.out


def test_global_options_work_before_and_after_the_command(tmp_path):
    cli = Cli(tmp_path)
    before = cli.run("--json", "--data-dir", cli.data_dir, "index", "list", data_dir=False)
    after = cli.run("index", "list", "--json", "--data-dir", cli.data_dir, data_dir=False)
    assert before.code == after.code == 0
    assert before.json() == after.json()
    assert [item["name"] for item in before.json()["items"]] == ["main"]


def test_the_data_directory_comes_from_the_option_then_the_environment(tmp_path):
    cli = Cli(tmp_path)
    cli.ok("index", "create", "from-option")
    other = str(tmp_path / "other")
    cli.ok("index", "create", "from-env", env={"TRAILGREP_DATA_DIR": other}, data_dir=False)
    assert os.path.isfile(os.path.join(cli.data_dir, "trailgrep.db"))
    assert os.path.isfile(os.path.join(other, "trailgrep.db"))
    shown = cli.ok("config", "show", "--json", env={"TRAILGREP_DATA_DIR": other},
                   data_dir=False).json()["settings"]
    assert {"name": "data_dir", "value": other, "from": "TRAILGREP_DATA_DIR"} in shown


def test_api_url_sends_the_command_to_a_server_with_the_key(tmp_path):
    transport = Scripted((200, {"items": [{"name": "remote", "events": 7}], "next": None}))
    seen = []
    cli = Cli(tmp_path, transport_factory=lambda url: seen.append(url) or transport)
    result = cli.ok("index", "list", "--api-url", API_URL, "--api-key", "tgk_abc",
                    data_dir=False)
    assert "remote" in result.out
    assert seen == [API_URL]
    assert transport.calls[0]["path"] == "/v1/indexes"
    assert transport.calls[0]["headers"]["authorization"] == "Bearer tgk_abc"
    assert not os.path.exists(cli.data_dir)          # the data directory was not opened
    env = cli.ok("index", "list", env={"TRAILGREP_API_URL": API_URL, "TRAILGREP_API_KEY": "tgk_env"},
                 data_dir=False)
    assert "remote" in env.out
    assert transport.calls[-1]["headers"]["authorization"] == "Bearer tgk_env"


def test_a_bad_api_url_is_a_usage_error(tmp_path):
    result = Cli(tmp_path).run("index", "list", "--api-url", "ftp://trailgrep.example.com")
    one_error(result, 2, "--api-url", "ftp://trailgrep.example.com")


def test_an_api_error_is_one_line_and_debug_adds_the_traceback(tmp_path):
    cli = Cli(tmp_path)
    plain = cli.run("index", "describe", "nope")
    line = one_error(plain, 1)
    assert "Traceback" not in plain.err and plain.out == ""
    debug = cli.run("index", "describe", "nope", "--debug")
    assert debug.code == 1
    assert "Traceback (most recent call last)" in debug.err
    assert debug.err.rstrip().splitlines()[-1] == line


def test_an_unexpected_error_is_one_line_too(tmp_path):
    def broken(config, env, log):
        raise RuntimeError("the disk\nis on fire")

    cli = Cli(tmp_path, app_factory=broken)
    result = cli.run("index", "list")
    one_error(result, 1, "cannot be opened", "the disk is on fire")
    assert "Traceback" in cli.run("index", "list", "--debug").err


def test_times_accept_rfc3339_epoch_now_and_offsets():
    now = 1798106400.0                                    # 2026-12-24T10:00:00Z
    assert times.resolve_time("now", now, "--end") == "2026-12-24T10:00:00Z"
    assert times.resolve_time("-15m", now, "--start") == "2026-12-24T09:45:00Z"
    assert times.resolve_time("-24h", now, "--since") == "2026-12-23T10:00:00Z"
    assert times.resolve_time("-7d", now, "--from") == "2026-12-17T10:00:00Z"
    assert times.resolve_time("1798106400", now, "--to") == "2026-12-24T10:00:00Z"
    assert times.resolve_time("2026-12-24T09:00:00Z", now, "--start") == "2026-12-24T09:00:00Z"
    assert times.resolve_time(None, now, "--start") is None
    assert times.epoch_of("-1h", now, "--start") == now - 3600
    with pytest.raises(UsageError) as caught:
        times.resolve_time("yesterday", now, "--start")
    assert "--start: 'yesterday' is not a time" in caught.value.message


def test_an_offset_after_a_time_option_is_not_taken_for_an_option():
    assert cli_parser.normalize(["query", "x", "--start", "-1h", "--end", "now"]) == \
        ["query", "x", "--start=-1h", "--end", "now"]
    assert cli_parser.normalize(["alerts", "list", "--since", "-24h"]) == \
        ["alerts", "list", "--since=-24h"]
    assert cli_parser.normalize(["query", "--", "--start", "-1h"]) == \
        ["query", "--", "--start", "-1h"]
    assert cli_parser.normalize(["query", "x", "--limit", "-1"]) == ["query", "x", "--limit", "-1"]
    for path, command, _ in cli_parser.walk(cli_parser.build_parser()):
        for action in cli_parser.options_of(command):
            if action.metavar == "TIME":
                assert set(action.option_strings) <= set(cli_parser.TIME_OPTIONS), path


def test_sizes():
    assert times.parse_size("200MB") == 200 * 1000 ** 2
    assert times.parse_size("1.5GB") == 1500 * 1000 ** 2
    assert times.parse_size("64MiB") == 64 * 1024 ** 2
    assert times.parse_size("4096") == 4096
    with pytest.raises(UsageError):
        times.parse_size("big")


def test_tables_records_and_csv():
    rows = [{"name": "main", "events": 6, "tags": ["a", "b"], "meta": {"x": 1}, "gone": None},
            {"name": "a-long-name", "events": 12345, "tags": [], "meta": {}, "gone": True}]
    text = table(rows, [("name", "name"), ("events", "events"), ("tags", "tags"),
                        ("x", "meta.x"), ("gone", "gone")])
    assert text.splitlines() == [
        "NAME         EVENTS  TAGS  X  GONE",
        "main         6       a, b  1  -",
        "a-long-name  12345   -     -  yes",
    ]
    assert table([], [("name", "name")], empty="Nothing here.") == "Nothing here."
    assert record([("id", "x"), ("a longer name", [1, 2])]) == \
        "id             x\na longer name  1, 2"
    assert to_csv(rows, [("name", "name"), ("tags", "tags")]) == \
        'name,tags\nmain,"[""a"",""b""]"\na-long-name,[]\n'
    assert cell("x" * 100) == "x" * 57 + "..."
    assert cell("two\nlines") == "two lines"
    assert human_bytes(1536) == "1.5 KB" and human_bytes(None) == "-"


def test_status_shows_the_parts_and_json(tmp_path):
    cli = Cli(tmp_path)
    text = cli.ok("status").out
    assert "status      ok" in text
    assert "engine      ok at %s, 1 indexes" % os.path.join(cli.data_dir, "chunks") in text
    assert cli.ok("status", "--json").json()["engine"]["status"] == "ok"


def test_status_that_is_not_ok_fails_with_the_reason(tmp_path):
    transport = Scripted((200, {"status": "degraded", "version": "0.1.0",
                                "engine": {"status": "down", "url": "http://127.0.0.1:7280",
                                           "error": "connection refused"},
                                "reasons": {"engine": "The search engine does not answer."}}))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    result = cli.run("status", "--api-url", API_URL, data_dir=False)
    one_error(result, 1, "The status is degraded", "The search engine does not answer.")
    assert "engine      down at http://127.0.0.1:7280" in result.out


def test_config_show_masks_secrets(tmp_path):
    cli = Cli(tmp_path)
    env = {"TRAILGREP_API_KEY": "tgk_0123456789abcdef0123456789abcdef",
           "TRAILGREP_API_URL": "https://ops:hunter2@trailgrep.example.com",
           "TRAILGREP_OBJSTORE_URL": "s3://example-logs/trailgrep"}
    result = cli.ok("config", "show", env=env)
    for secret in ("hunter2", "tgk_0123456789abcdef0123456789abcdef", cli.env["TRAILGREP_SECRET_KEY"]):
        assert secret not in result.out
    assert "(set, hidden)" in result.out
    assert "https://***@trailgrep.example.com" in result.out
    rows = {row["name"]: row for row in cli.ok("config", "show", "--json", env=env)
            .json()["settings"]}
    assert rows["secret_key"] == {"name": "secret_key", "value": "(set, hidden)",
                                  "from": "TRAILGREP_SECRET_KEY"}
    assert rows["objstore_url"]["value"] == "s3://example-logs/trailgrep"
    assert rows["objstore_url"]["from"] != "default"
    assert rows["engine_url"]["from"] == "default"


def test_config_show_reports_every_bad_setting(tmp_path):
    result = Cli(tmp_path).run("config", "show", env={"TRAILGREP_LISTEN": "nope",
                                                     "TRAILGREP_QUERY_MAX_LIMIT": "many"})
    line = one_error(result, 2, "The settings cannot be used")
    assert "listen" in line and "query_max_limit" in line


@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_completion_prints_a_script_that_knows_every_command(shell, tmp_path):
    script = Cli(tmp_path).ok("completion", shell).out
    assert "complete -o default -F _trailgrep trailgrep" in script
    assert ("bashcompinit" in script) == (shell == "zsh")
    for name in SPEC_COMMANDS + ADDED_COMMANDS:
        assert '"%s") words=' % name in script
    assert '"rules") words="validate test list sync enable disable import-sigma backtest ' \
        'backtest-all"' in script
    assert '"auth") words="mfa password sessions"' in script
    assert '"auth mfa") words="status disable recovery-codes reset"' in script
    assert '"completion") words="' in script and " bash zsh" in script
    if shell == "bash":
        checked = subprocess.run(["bash", "-n"], input=script.encode(), check=False,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert checked.returncode == 0, checked.stderr


def test_completion_for_an_unknown_shell_is_a_usage_error(tmp_path):
    one_error(Cli(tmp_path).run("completion", "fish"), 2, "invalid choice: 'fish'")


def test_json_output_is_valid_json_for_every_list_command(tmp_path):
    cli = Cli(tmp_path)
    for name in ("index list", "rules list", "alerts list", "sinks list", "lookup list",
                 "keys list", "users list", "packs list", "cases list", "connections list",
                 "backfill status", "sources list"):
        shown = json.loads(cli.ok(*(name.split() + ["--json"])).out)
        assert isinstance(shown["items"], list), name
