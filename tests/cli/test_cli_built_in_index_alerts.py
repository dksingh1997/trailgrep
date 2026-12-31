"""The command line prints no alert of the audit log for an API key without
`audit:read`.

With `--api-url` and `--api-key` a command asks the server as that key. A key whose
role reads every index was shown every stored alert, and `*` reaches no built-in index:
`trailgrep alerts list` printed the account and the addresses out of audit events the
key may not read. On the data directory itself a command acts as the system, as before,
and is shown everything.

The whole server answers (every route module, every service) through `LocalTransport`
with real authentication by API key. Nothing opens a socket.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "server"))

from built_in_world import ADDRESSES, RULE, WHO, by_search, key_for, people  # noqa: E402
from cli_testlib import API_URL, Cli  # noqa: E402
from scope_world import whole_app  # noqa: E402
from server_testlib import Client, Clock  # noqa: E402

from trailgrep.sdk import LocalTransport  # noqa: E402

#: Wide enough for the alert: the clock of the command line is days after it.
SINCE = "-30d"


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
    made = whole_app(tmp_path, [], clock)
    yield made
    made.close()


@pytest.fixture
def world(app, clock):
    """The alert of the audit log in a case, written to `_detections` as well."""
    admin = Client(app)
    assert admin.setup().status == 201
    people(app, admin)
    alert_id = by_search(app, admin, clock, "events")[0]
    made = admin.post("/v1/cases", {"title": "Refused sign-ins", "alerts": [alert_id]})
    assert made.status == 201, made.data()
    app.services["sysindex"].drain_outbox()
    app.services["sysindex"].flush()
    return {"alert": alert_id, "case": made.json_body()["id"]}


@pytest.fixture
def remote(tmp_path, app):
    """`run(role, *argv)`: one command as an API key of that role, through the server."""
    cli = Cli(tmp_path / "elsewhere",
              transport_factory=lambda base_url: LocalTransport(app, authenticate=True))
    cli.clock.now = app.now()
    keys = {}

    def run(role, *argv):
        if role not in keys:
            keys[role] = key_for(app, role, role + "-terminal")
        return cli.run(*(list(argv) + ["--api-url", API_URL, "--api-key", keys[role]]),
                       data_dir=False)
    return run


def tells(result, world):
    text = result.out + result.err
    return any(word in text for word in [WHO, world["alert"]] + ADDRESSES)


def test_a_key_without_the_permission(app, world, remote):
    listed = remote("triage", "alerts", "list", "--since", SINCE, "--json")
    assert listed.code == 0 and listed.json()["items"] == []
    plain = remote("triage", "alerts", "list", "--since", SINCE)
    assert plain.code == 0 and not tells(plain, world) and RULE not in plain.out
    shown = remote("triage", "alerts", "show", world["alert"])
    assert shown.code == 1 and WHO not in shown.out + shown.err and shown.out == ""
    cases = remote("triage", "cases", "list", "--json")
    assert cases.code == 0 and cases.json()["items"] == []
    case = remote("triage", "cases", "show", world["case"])
    assert case.code == 1 and not tells(case, world)
    figures = remote("triage", "cases", "metrics", "--start", "all", "--json")
    assert figures.code == 0 and figures.json()["open_now"]["total"] == 0
    for text in ("_index=_detections", "_index=_detections | stats count() as n by rule_id",
                 "_index=_detections | fields title, samples"):
        found = remote("triage", "query", text, "--start", SINCE, "--format", "json")
        assert found.code == 0 and not tells(found, world) and RULE not in found.out, text


def test_a_key_with_the_permission(app, world, remote):
    """The control: the same commands print it for the key that reads the audit log."""
    listed = remote("auditor", "alerts", "list", "--since", SINCE, "--json")
    assert [item["id"] for item in listed.json()["items"]] == [world["alert"]]
    shown = remote("auditor", "alerts", "show", world["alert"])
    assert shown.code == 0 and WHO in shown.out
    cases = remote("auditor", "cases", "list", "--json")
    assert [item["id"] for item in cases.json()["items"]] == [world["case"]]
    assert remote("auditor", "cases", "show", world["case"]).code == 0
    found = remote("auditor", "query", "_index=_detections", "--start", SINCE,
                   "--format", "json")
    assert found.code == 0 and RULE in found.out


def test_on_the_data_directory_a_command_is_shown_everything(tmp_path, app, world):
    """A command that opens the data directory acts as the system."""
    cli = Cli(tmp_path)                 # the same folder the server of the test keeps
    cli.clock.now = app.now()
    listed = cli.ok("alerts", "list", "--since", SINCE, "--json").json()["items"]
    assert [item["id"] for item in listed] == [world["alert"]]
    assert WHO in cli.ok("alerts", "show", world["alert"]).out
    assert [item["id"] for item in cli.ok("cases", "list", "--json").json()["items"]] \
        == [world["case"]]
