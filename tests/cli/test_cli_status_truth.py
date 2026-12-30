"""`status` and `doctor` when the server runs without something it needs.

Three ways a server came up after a restore and said that all was well:

- `detect.db` could not be opened: the detect service kept its state in memory, took
  maintenance windows and overrides with 2xx, and lost them at the next restart;
- `connections.db` or `reports.db` could not be opened: the service did not start, the
  status listed it under `services.missing` and still answered `ok`;
- the secret key was not the one the data was saved under: no stored secret could be
  read, `doctor` said `ok secret key` and the status said `ok`.

Each is now a reason of the status, which is `degraded` (exit status 1), and a failed
check of `doctor` (exit status 3). Nothing opens a socket; all keys are invented.
"""

import json
import os
import sqlite3

import pytest
from cli_testlib import API_URL, RULE, Cli, Scripted, session

from trailgrep.sdk import ApiError

RULE_ID = "test.team-a-seen"
FIRST_KEY = "test-key-not-real-first-0001"
WRONG = {"TRAILGREP_SECRET_KEY": "test-key-not-real-OTHER-0009"}


def damage(cli, name):
    """The database `name` of a stopped server loses its first bytes. As after a clean
    stop, the write-ahead log is folded into the file first, so the file alone is the
    database."""
    path = os.path.join(cli.data_dir, name)
    assert os.path.isfile(path)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    with open(path, "r+b") as handle:
        handle.write(b"\x00" * 16)
    return path


def status_of(cli, **options):
    """(exit status, the JSON of `status`, standard error)."""
    shown = cli.run("status", "--json", **options)
    return shown.code, shown.json(), shown.err


def failed_lines(result):
    return [line for line in result.out.splitlines() if line.startswith("FAIL")]


# ------------------------------------------------------------ detect.db cannot be opened


def without_detect_state(tmp_path):
    cli = Cli(tmp_path)
    with session(cli) as client:
        client.rules.create(RULE)
        first = client.rules.add_maintenance_window(RULE_ID, "planned work", duration="3d")
        assert first["id"] in json.dumps(client.rules.maintenance_windows(RULE_ID))
    return cli, damage(cli, "detect.db")


def test_a_healthy_server_is_ok_and_names_nothing(tmp_path):
    cli = Cli(tmp_path)
    with session(cli) as client:
        client.rules.create(RULE)
    code, status, err = status_of(cli)
    assert (code, status["status"], err) == (0, "ok", "")
    assert status["services"]["failed"] == {} and status["services"]["impaired"] == {}
    assert status["services"]["missing"] == [] and status["store"]["secrets_unreadable"] == 0
    assert status["reasons"] == {}


def test_status_is_degraded_while_the_detection_state_is_in_memory_only(tmp_path):
    cli, _ = without_detect_state(tmp_path)
    cli.logs[:] = []
    code, status, err = status_of(cli)
    assert [line for line in cli.logs if "kept in memory only" in line], "the fault was not hit"
    assert code == 1 and status["status"] == "degraded"
    assert "detect" in status["services"]["running"]           # rules are still evaluated
    assert list(status["services"]["impaired"]) == ["detect"]
    why = status["services"]["impaired"]["detect"]
    assert "detect.db" in why and "file is not a database" in why and "restart" in why
    assert status["reasons"]["services.detect"] == "The detect service is impaired: " + why
    assert "The status is degraded." in err and "detect.db" in err

    shown = cli.run("status")                                   # the text an operator reads
    assert shown.code == 1 and shown.out.splitlines()[0].split() == ["status", "degraded"]
    assert "services.detect" in shown.err and "impaired" in shown.err


def test_doctor_fails_while_the_detection_state_is_in_memory_only(tmp_path):
    cli, _ = without_detect_state(tmp_path)
    doctor = cli.run("doctor")
    assert doctor.code == 3
    failed = failed_lines(doctor)
    assert len(failed) == 1 and failed[0].split()[:2] == ["FAIL", "services"]
    assert "detect is impaired" in failed[0] and "detect.db" in failed[0]
    assert "Fix: " in failed[0] and "trailgrep restore" in failed[0]
    assert doctor.out.splitlines()[-1] == "10 checks: 9 passed, 1 failed."
    shown = cli.run("doctor", "--json")
    assert shown.code == 3 and shown.json()["ok"] is False
    assert [check["name"] for check in shown.json()["checks"] if not check["ok"]] == ["services"]


def test_health_says_that_the_detection_state_is_not_being_saved(tmp_path):
    cli, _ = without_detect_state(tmp_path)
    with session(cli) as client:
        rules = client.health.part("rules")
        assert rules["level"] == "warn" and rules["status"] == "degraded"
        assert rules["summary"].endswith("the detection state is not being saved")
        assert "detect.db" in rules["impaired"] and "detect.db" in rules["fix"]
        overall = client.get("/v1/health")
        assert overall["status"] == "degraded"
        assert "the detection state is not being saved" in overall["summary"].lower()


def test_a_change_that_would_be_lost_is_refused_not_taken(tmp_path):
    """A maintenance window or an override taken into memory answered 2xx and was gone
    after the restart, and with it the mute the operator asked for."""
    cli, _ = without_detect_state(tmp_path)
    with session(cli) as client:                 # the server starts again, and answers
        for change in (
                lambda: client.rules.add_maintenance_window(RULE_ID, "patch night",
                                                            duration="2d"),
                lambda: client.rules.set_overrides(RULE_ID, severity="low")):
            with pytest.raises(ApiError) as refused:
                change()
            assert refused.value.status == 503
            assert refused.value.code == "detect_state_unavailable"
            assert "This change was not made" in refused.value.message
            assert "detect.db" in refused.value.message
        assert client.rules.maintenance_windows(RULE_ID)["items"] == []
        assert client.rules.get(RULE_ID)["id"] == RULE_ID      # reading still works
    with session(cli) as client:                 # and is restarted: nothing was half kept
        assert client.rules.maintenance_windows(RULE_ID)["items"] == []


def test_once_the_file_can_be_opened_again_changes_are_kept_across_a_restart(tmp_path):
    cli, path = without_detect_state(tmp_path)
    assert status_of(cli)[1]["status"] == "degraded"
    os.remove(path)                              # the operator moves the damaged file away
    with session(cli) as client:
        made = client.rules.add_maintenance_window(RULE_ID, "patch night", duration="2d")
    with session(cli) as client:
        assert made["id"] in json.dumps(client.rules.maintenance_windows(RULE_ID))
    code, status, _ = status_of(cli)
    assert code == 0 and status["status"] == "ok" and status["services"]["impaired"] == {}
    assert cli.ok("doctor").out.splitlines()[-1] == "9 checks: 9 passed, 0 failed."


# -------------------------------------------------------- a service that did not start


def without_service(tmp_path, name):
    cli = Cli(tmp_path)
    with session(cli) as client:
        client.connections.create({"source_type": "custom:json", "method": "push",
                                   "name": "App logs"})
    damage(cli, name)
    return cli


SERVICES = [("connections.db", "connections"), ("reports.db", "reports")]


@pytest.mark.parametrize("name, service", SERVICES)
def test_status_is_degraded_while_a_service_did_not_start(tmp_path, name, service):
    cli = without_service(tmp_path, name)
    code, status, err = status_of(cli)
    assert status["services"]["missing"] == [service]       # the server knew all along
    assert code == 1 and status["status"] == "degraded"
    assert list(status["services"]["failed"]) == [service]
    assert "DatabaseError: file is not a database" in status["services"]["failed"][service]
    reason = status["reasons"]["services.%s" % service]
    assert reason.startswith("The %s service is not running: it did not start" % service)
    assert "The status is degraded." in err and "not running" in err


def test_health_fails_for_a_service_that_did_not_start(tmp_path):
    """Not `unknown`, which the overall reading passes over: the service was to run."""
    cli = without_service(tmp_path, "connections.db")
    with session(cli) as client:
        sources = client.health.part("sources")
        assert sources["level"] == "fail" and sources["status"] == "down"
        assert sources["summary"] == (
            "The connections service did not start (DatabaseError: file is not a "
            "database), so no source is collected and nothing is ingested.")
        assert "trailgrep restore" in sources["fix"]
        overall = client.get("/v1/health")
        assert overall["status"] == "down"
        assert overall["summary"] == "The connections service did not start"


@pytest.mark.parametrize("name, service", SERVICES)
def test_the_text_of_status_names_the_service_that_did_not_start(tmp_path, name, service):
    cli = without_service(tmp_path, name)
    shown = cli.run("status")
    assert shown.code == 1 and shown.out.splitlines()[0].split() == ["status", "degraded"]
    assert "The %s service is not running" % service in shown.err


@pytest.mark.parametrize("name, service", SERVICES)
def test_doctor_names_the_service_that_did_not_start(tmp_path, name, service):
    cli = without_service(tmp_path, name)
    doctor = cli.run("doctor")
    failed = failed_lines(doctor)
    # Without the connections service the storage accounts cannot be read either.
    assert doctor.code == 3 and len(failed) == (2 if service == "connections" else 1)
    assert failed[0].split()[:2] == ["FAIL", "services"]
    assert "%s did not start (DatabaseError: file is not a database)" % service in failed[0]
    assert "Fix: " in failed[0] and "trailgrep restore" in failed[0]


def test_two_services_that_did_not_start_are_both_named(tmp_path):
    cli = without_service(tmp_path, "connections.db")
    damage(cli, "reports.db")
    code, status, _ = status_of(cli)
    assert code == 1 and sorted(status["services"]["failed"]) == ["connections", "reports"]
    assert status["services"]["missing"] == ["connections", "reports"]
    failed = failed_lines(cli.run("doctor"))
    assert failed[0].split()[:2] == ["FAIL", "services"]
    assert "connections did not start" in failed[0] and "reports did not start" in failed[0]


# ---------------------------------------------------------------- the wrong secret key


def restored_with_the_wrong_key(tmp_path):
    cli = Cli(tmp_path)
    cli.env["TRAILGREP_SECRET_KEY"] = FIRST_KEY
    with session(cli) as client:
        client.sinks.create({"name": "hook", "type": "webhook", "config": {
            "url": "https://hooks.example.test/x", "hmac_secret": "hmac-not-real-1",
            "headers": {"X-Token": "header-not-real-1"}}})
    found = cli.ok("admin", "rotate-secrets", "--status", "--json", env=WRONG).json()
    assert (found["values"], found["unreadable"]) == (2, 2)
    return cli


def test_doctor_fails_when_the_stored_secrets_cannot_be_read_with_the_key(tmp_path):
    cli = restored_with_the_wrong_key(tmp_path)
    doctor = cli.run("doctor", env=WRONG)
    assert doctor.code == 3
    failed = failed_lines(doctor)
    assert len(failed) == 1 and failed[0].split()[:3] == ["FAIL", "secret", "key"]
    assert "TRAILGREP_SECRET_KEY is set, and 2 stored secrets are encrypted with another key" \
        in failed[0]
    assert "TRAILGREP_SECRET_KEY_OLD" in failed[0] and "rotate-secrets --status" in failed[0]
    assert doctor.out.splitlines()[-1] == "9 checks: 8 passed, 1 failed."
    assert WRONG["TRAILGREP_SECRET_KEY"] not in doctor.out + doctor.err
    assert cli.ok("doctor").out.splitlines()[-1] == "9 checks: 9 passed, 0 failed."


def test_status_says_that_the_stored_secrets_cannot_be_read(tmp_path):
    cli = restored_with_the_wrong_key(tmp_path)
    code, status, err = status_of(cli, env=WRONG)
    assert code == 1 and status["status"] == "degraded"
    assert status["store"]["secret_key_set"] is True
    assert status["store"]["secrets_unreadable"] == 2
    reason = status["reasons"]["store.secrets"]
    assert reason.startswith("2 stored secrets are encrypted with a key this server was not "
                             "started with")
    assert "TRAILGREP_SECRET_KEY_OLD" in reason and "store.secrets" in err
    code, status, _ = status_of(cli)                    # the key the data was saved under
    assert code == 0 and status["store"]["secrets_unreadable"] == 0


def test_a_key_that_is_being_rotated_is_not_a_wrong_key(tmp_path):
    """The earlier key is given: every stored secret can be read, so nothing is wrong."""
    cli = restored_with_the_wrong_key(tmp_path)
    rotating = dict(WRONG, TRAILGREP_SECRET_KEY_OLD=FIRST_KEY)
    code, status, _ = status_of(cli, env=rotating)
    assert code == 0 and status["status"] == "ok" and status["store"]["secrets_unreadable"] == 0
    assert cli.ok("doctor", env=rotating).out.splitlines()[-1] == "9 checks: 9 passed, 0 failed."


def test_without_any_key_the_stored_secrets_are_unreadable_too(tmp_path):
    cli = restored_with_the_wrong_key(tmp_path)
    cli.env = {}
    code, status, _ = status_of(cli)
    assert code == 1 and status["store"]["secret_key_set"] is False
    assert status["store"]["secrets_unreadable"] == 2
    failed = failed_lines(cli.run("doctor"))
    assert [line.split()[1:3] for line in failed] == [["secret", "key"]]
    assert "TRAILGREP_SECRET_KEY is not set" in failed[0]


def test_doctor_of_a_server_reads_the_same_from_its_status(tmp_path):
    """The other entry point: `doctor --api-url` asks the server."""
    answer = {"status": "degraded", "version": "1.0", "engine": {"status": "ok", "url": "x"},
              "store": {"secret_key_set": True, "secrets_unreadable": 3},
              "services": {"running": ["detect"], "missing": ["reports"],
                           "failed": {"reports": "DatabaseError: file is not a database"},
                           "impaired": {"detect": "its state file detect.db could not be "
                                                  "opened."}}}
    transport = Scripted((200, answer), (200, {"items": [], "next": None}))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    doctor = cli.run("--api-url", API_URL, "--api-key", "tgk_" + "0" * 32, "doctor",
                     data_dir=False)
    failed = failed_lines(doctor)
    assert doctor.code == 3 and [line.split()[1] for line in failed] == ["secret", "services"]
    assert "set on the server, and 3 stored secrets are encrypted with another key" in failed[0]
    assert "reports did not start (DatabaseError: file is not a database)" in failed[1]
    assert "detect is impaired: its state file detect.db could not be opened." in failed[1]
