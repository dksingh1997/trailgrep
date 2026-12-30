"""The text of `trailgrep status` shows the services that did not start, the services
that run without something they need, and the platform watchdog.

The status object had them (`services.failed`, `services.impaired`, `watchdog`) and
`--json` printed them. The text an operator reads had no row for any of them: only the
error line at the end said why the status was not `ok`.
"""

import pytest
from cli_testlib import API_URL, Cli, Scripted

from trailgrep.cli.commands.server import _trouble_rows

KEY = "tgk_" + "0" * 32


def rows_of(text, name):
    """The values of the rows called `name` in the status text."""
    return [line.split(None, 1)[1] for line in text.splitlines()
            if line.split(None, 1)[:1] == [name] and len(line.split(None, 1)) == 2]


def answer(**parts):
    status = {"status": "degraded", "version": "1.0",
              "engine": {"status": "ok", "url": "x", "indexes": 1},
              "store": {"secret_key_set": True}, "scheduler": {"running": True},
              "reasons": {"services.reports": "The reports service is not running."}}
    status.update(parts)
    return status


def text_of(tmp_path, status):
    transport = Scripted((200, status))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    return cli.run("--api-url", API_URL, "--api-key", KEY, "status", data_dir=False)


# --------------------------------------------------------------------------- the rows


@pytest.mark.parametrize("watchdog, expected", [
    ({"expected": True, "running": True, "start_failures": 0}, "running"),
    ({"expected": True, "running": True, "start_failures": 1},
     "running (1 start refused)"),
    ({"expected": True, "running": False, "start_failures": 3},
     "not running; the server keeps trying to start it (3 starts refused)"),
    ({"expected": True, "running": False, "start_failures": 0},
     "not running; the server keeps trying to start it"),
    ({"expected": False, "running": False, "start_failures": 0},
     "not meant to run in this process"),
    ({}, "not meant to run in this process"),
])
def test_the_watchdog_row_says_whether_it_runs(watchdog, expected):
    assert _trouble_rows({"watchdog": watchdog}) == [("watchdog", expected)]


def test_each_failed_and_each_impaired_service_has_a_row_of_its_own():
    rows = _trouble_rows({"services": {
        "failed": {"reports": "DatabaseError: file is not a database",
                   "connections": "OSError: disk full"},
        "impaired": {"detect": "its state file detect.db could not be opened."}}})
    assert rows == [
        ("service", "connections did not start: OSError: disk full"),
        ("service", "reports did not start: DatabaseError: file is not a database"),
        ("service", "detect impaired: its state file detect.db could not be opened."),
    ]


@pytest.mark.parametrize("status", [
    {},                                                   # a server from before these
    {"watchdog": None, "services": {"running": ["detect"], "missing": []}},
    {"watchdog": None, "services": {"failed": {}, "impaired": {}}},
    {"watchdog": "yes", "services": ["detect"]},          # not what a server sends
    {"watchdog": None, "services": {"failed": ["reports"], "impaired": None}},
])
def test_a_status_without_them_gets_no_row(status):
    assert _trouble_rows(status) == []


# ----------------------------------------------------------------------- the command


def test_the_text_of_status_has_the_rows_and_still_fails(tmp_path):
    shown = text_of(tmp_path, answer(
        services={"running": ["detect"], "missing": ["reports"],
                  "failed": {"reports": "DatabaseError: file is not a database"},
                  "impaired": {"detect": "its state file detect.db could not be opened."}},
        watchdog={"expected": True, "running": False, "start_failures": 2}))
    assert shown.code == 1 and shown.out.splitlines()[0].split() == ["status", "degraded"]
    assert rows_of(shown.out, "watchdog") == [
        "not running; the server keeps trying to start it (2 starts refused)"]
    assert rows_of(shown.out, "service") == [
        "reports did not start: DatabaseError: file is not a database",
        "detect impaired: its state file detect.db could not be opened."]
    assert "The status is degraded." in shown.err


def test_the_rows_come_after_the_scheduler_and_a_healthy_server_has_no_service_row(tmp_path):
    shown = text_of(tmp_path, answer(
        status="ok", reasons={}, services={"failed": {}, "impaired": {}},
        watchdog={"expected": True, "running": True, "start_failures": 0}))
    names = [line.split()[0] for line in shown.out.splitlines()]
    assert shown.code == 0
    assert names.index("watchdog") == names.index("scheduler") + 1
    assert rows_of(shown.out, "watchdog") == ["running"] and "service" not in names


def test_a_server_that_sends_neither_prints_what_it_printed_before(tmp_path):
    shown = text_of(tmp_path, answer(status="ok", reasons={}))
    names = [line.split()[0] for line in shown.out.splitlines()]
    assert shown.code == 0 and "watchdog" not in names and "service" not in names


def test_json_is_the_status_object_unchanged(tmp_path):
    status = answer(watchdog={"expected": True, "running": False, "start_failures": 2})
    transport = Scripted((200, status))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    shown = cli.run("--api-url", API_URL, "--api-key", KEY, "status", "--json",
                    data_dir=False)
    assert shown.code == 1 and shown.json() == status
