"""`trailgrep status` and `trailgrep doctor` on the role of the process, the worker lease and
the index prefix of the deployment (`TRAILGREP_ENGINE_INDEX_PREFIX`), and what every command
says when that variable is malformed."""

import importlib
import os
import subprocess
import sys

import pytest
from cli_testlib import API_URL, REPO, RULE, Cli, Scripted, one_error

MALFORMED = "Acme_Prod"
MESSAGE = ("TRAILGREP_ENGINE_INDEX_PREFIX is 'Acme_Prod'. It must be 2 to 32 characters, start "
           "with a lowercase letter, hold only lowercase letters, digits and hyphens, and "
           "end with a hyphen, for example acme-prod-.")


def status_body(process, **engine):
    found = {"status": "ok", "url": "http://quickwit.example.com:7280", "indexes": 3}
    found.update(engine)
    return {"status": "ok", "version": "0.1.0", "engine": found, "process": process}


def remote_status(tmp_path, body):
    transport = Scripted((200, body))
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    return cli.ok("status", "--api-url", API_URL, data_dir=False).out


def squeezed(text):
    """The lines of a printed table with each run of spaces as one."""
    return [" ".join(line.split()) for line in text.splitlines()]


def row(text, name):
    lines = [line for line in text.splitlines() if line.startswith(name + " ")]
    assert len(lines) == 1, text
    return lines[0][len(name):].strip()


# ------------------------------------------------------------- the role and the lease


def test_status_on_a_data_directory_says_that_no_server_holds_the_lease(tmp_path):
    cli = Cli(tmp_path)
    text = cli.ok("status").out
    assert row(text, "process") == (
        "this command, which is not a server and runs no background work. No process "
        "holds the worker lease: nothing collects data or runs detections until a server "
        "starts.")
    assert "status      ok" in text, "the other rows keep their place"
    shown = cli.ok("status", "--json").json()["process"]
    assert shown["role"] == "inactive" and shown["lease"]["holder"] is None


@pytest.mark.parametrize("process, expected", [
    ({"role": "primary", "lease": {"timeout_seconds": 30.0, "holder": {
        "host": "web-1.example.com", "pid": 4242, "live": True, "this_process": True}}},
     "primary: it serves requests and runs the background work. It holds the worker lease."),
    ({"role": "standby", "lease": {"timeout_seconds": 30.0, "holder": {
        "host": "web-1.example.com", "pid": 4242, "live": True, "this_process": False}}},
     "standby: it serves requests and takes over the background work when the holder of "
     "the worker lease stops. The worker lease is held by host web-1.example.com, pid 4242."),
    ({"role": "api", "lease": {"timeout_seconds": 30.0, "holder": None}},
     "api: it serves requests and never runs the background work. No process holds the "
     "worker lease: nothing collects data or runs detections until a server starts."),
    ({"role": "api", "lease": {"timeout_seconds": 30.0, "holder": {
        "host": "web-1.example.com", "pid": 4242, "live": False, "this_process": False,
        "seconds_since_renewal": 95.25}}},
     "api: it serves requests and never runs the background work. The worker lease was "
     "held by host web-1.example.com, pid 4242, which last renewed it 95 seconds ago. "
     "Another process may take it after 30 seconds without a renewal."),
    ({"role": "worker", "lease": {"holder": {"host": "job-1.example.com", "pid": 7,
                                             "live": True, "this_process": True}}},
     "worker: it runs the background work and its API is closed. It holds the worker lease."),
])
def test_status_shows_the_role_of_the_server_and_the_holder_of_the_lease(
        tmp_path, process, expected):
    assert row(remote_status(tmp_path, status_body(process)), "process") == expected


def test_status_of_a_server_that_does_not_say_its_role_has_no_process_row(tmp_path):
    text = remote_status(tmp_path, status_body(None))
    assert "process" not in text and "index prefix" not in text


# ---------------------------------------------------------------------- index prefix


def test_status_and_doctor_show_an_index_prefix_that_is_not_the_default(tmp_path, monkeypatch):
    import trailgrep.engine as engine
    cli = Cli(tmp_path)
    assert "index prefix" not in cli.ok("status").out, "the default is not a row"
    assert "ok index prefix trailgrep- (the default)" in squeezed(cli.ok("doctor").out)

    monkeypatch.setattr(engine, "INDEX_PREFIX", "acme-prod-")
    text = cli.ok("status").out
    assert row(text, "index prefix") == (
        "acme-prod- (TRAILGREP_ENGINE_INDEX_PREFIX): every index of this deployment is "
        "acme-prod-<name> in the engine")
    assert [line.split()[0] for line in text.splitlines()[:5]] == [
        "status", "version", "where", "engine", "index"], "it follows the engine"
    checked = cli.ok("doctor")
    assert "ok index prefix acme-prod- (TRAILGREP_ENGINE_INDEX_PREFIX): every index of this " \
        "deployment is acme-prod-<name> in the engine" in squeezed(checked.out)
    assert checked.out.splitlines()[-1] == "9 checks: 9 passed, 0 failed."


def test_through_a_server_the_prefix_is_the_servers_and_only_when_it_says_it(
        tmp_path, monkeypatch):
    import trailgrep.engine as engine
    process = {"role": "primary", "lease": {"holder": None}}
    # This machine's own prefix says nothing about the server's.
    monkeypatch.setattr(engine, "INDEX_PREFIX", "laptop-")
    assert "index prefix" not in remote_status(tmp_path / "a", status_body(process))
    said = remote_status(tmp_path / "b", status_body(process, index_prefix="acme-prod-"))
    assert row(said, "index prefix").startswith("acme-prod- (TRAILGREP_ENGINE_INDEX_PREFIX)")
    usual = remote_status(tmp_path / "c", status_body(process, index_prefix="trailgrep-"))
    assert "index prefix" not in usual


# ------------------------------------------------------------- a malformed prefix


@pytest.fixture()
def malformed(monkeypatch):
    """The process has a malformed `TRAILGREP_ENGINE_INDEX_PREFIX`. The engine module reads
    the variable when it is first imported and refuses to load, so the loaded module is
    set aside for the test; `monkeypatch` puts it back."""
    importlib.import_module("trailgrep.engine")
    monkeypatch.setenv("TRAILGREP_ENGINE_INDEX_PREFIX", MALFORMED)
    monkeypatch.delitem(sys.modules, "trailgrep.engine")
    with pytest.raises(ValueError):
        importlib.import_module("trailgrep.engine")


def said_once(result):
    """The failure is the variable's own message, on one line, with status 2."""
    assert one_error(result, 2) == "trailgrep: " + MESSAGE, result
    assert "Traceback" not in result.err and "ValueError" not in result.err
    assert result.out == ""


def test_a_malformed_prefix_stops_every_command_that_needs_the_engine_in_one_line(
        tmp_path, malformed):
    served = []
    cli = Cli(tmp_path, serve_main=lambda argv, env=None, out=None: served.append(argv) or 0)
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "a.json").write_text('{"msg": "hello"}\n', encoding="utf-8")
    for argv in (("status",), ("index", "list"), ("query", "*"), ("users", "list"),
                 ("alerts", "list"), ("serve",),
                 ("ingest", str(logs), "--index", "main", "--source", "custom:json")):
        said_once(cli.run(*argv))
    assert cli.apps == [] and served == [], "nothing was opened or started"
    assert not os.path.exists(cli.data_dir)


def test_a_malformed_prefix_met_anywhere_else_is_the_same_line(tmp_path, malformed):
    """A command that reaches the engine module by a path of its own, here a benchmark
    suite: the import fails inside it, and the answer is still the variable's message."""
    cli = Cli(tmp_path, bench_root=REPO,
              bench_run=lambda name, argv: importlib.import_module("trailgrep.engine"))
    said_once(cli.run("bench", "ingest"))
    traced = cli.run("--debug", "bench", "ingest")
    assert traced.code == 2 and "Traceback" in traced.err
    assert traced.err.splitlines()[-1] == "trailgrep: " + MESSAGE


def test_another_value_error_is_not_taken_for_the_prefix(tmp_path):
    def stop(name, argv):
        raise ValueError("something else")
    cli = Cli(tmp_path, bench_root=REPO, bench_run=stop)
    one_error(cli.run("bench", "ingest"), 1, "ValueError: something else", "--debug")


def test_doctor_fails_on_a_malformed_prefix_and_checks_what_does_not_need_it(
        tmp_path, malformed):
    probed = []
    cli = Cli(tmp_path, engine_probe=lambda url: probed.append(url) or (True, "answers"))
    result = cli.run("doctor")
    one_error(result, 3, "1 check failed: index prefix.")
    lines = result.out.splitlines()
    assert [line.split()[0] for line in lines[:-1]] == ["ok"] * 5 + ["FAIL"]
    assert squeezed(lines[5]) == [
        "FAIL index prefix " + MESSAGE + " Fix: Correct TRAILGREP_ENGINE_INDEX_PREFIX, or unset "
        "it to use the default. The server and every command must run with the same value."]
    assert lines[-1] == "6 checks: 5 passed, 1 failed."
    assert probed == [], "the engine is not asked: its client does not load"
    shown = cli.run("doctor", "--json")
    assert shown.code == 3
    failed = [check for check in shown.json()["checks"] if not check["ok"]]
    assert [(check["name"], check["detail"]) for check in failed] == [("index prefix", MESSAGE)]


def test_commands_that_do_not_need_the_engine_still_run(tmp_path, malformed):
    cli = Cli(tmp_path)
    assert cli.ok("version").out.startswith("trailgrep ")
    assert "data_dir" in cli.ok("config", "show").out
    assert "1 rule file checked: 1 valid" in cli.ok("rules", "validate",
                                                    cli.write("rule.yaml", RULE)).out
    # through a server, the server talks to the engine: this machine's variable is not used
    text = remote_status(tmp_path / "remote", status_body(
        {"role": "primary", "lease": {"holder": None}}, index_prefix="acme-prod-"))
    assert row(text, "index prefix").startswith("acme-prod- ")


def test_a_real_process_with_a_malformed_prefix_prints_one_line(tmp_path):
    """The whole path, as a shell runs it. The command stops before it opens the data
    directory or the engine, so nothing is connected to."""
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": os.path.join(REPO, "src"),
           "TRAILGREP_ENGINE_INDEX_PREFIX": MALFORMED,
           "TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"}
    done = subprocess.run([sys.executable, "-m", "trailgrep", "index", "list", "--data-dir",
                           str(tmp_path / "data")], env=env, cwd=str(tmp_path),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    assert done.returncode == 2 and done.stdout == b""
    assert done.stderr.decode("utf-8") == "trailgrep: " + MESSAGE + "\n"
    assert not (tmp_path / "data").exists()


@pytest.mark.parametrize("variable, accepted", [
    ("TRAILGREP_PRESSURE_MEMORY_PERCENT", "between 10 and 100"),
    ("TRAILGREP_PRESSURE_CPU_PERCENT", "between 1 and 100"),
    ("TRAILGREP_PRESSURE_CPU_LOST_MS", "between 1 and 60000"),
    ("TRAILGREP_PRESSURE_CPU_SECONDS", "between 1 and 3600"),
])
def test_a_real_process_with_a_malformed_pressure_setting_prints_one_line(
        tmp_path, variable, accepted):
    """The pressure settings are read when a module that the `node` commands name is
    loaded, which is while the commands are registered and before anything catches an
    error: a wrong one ended every command, `index list` as much as `serve`, in a
    traceback."""
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": os.path.join(REPO, "src"),
           variable: "abc", "TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"}
    done = subprocess.run([sys.executable, "-m", "trailgrep", "index", "list", "--data-dir",
                           str(tmp_path / "data")], env=env, cwd=str(tmp_path),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    assert done.returncode == 2 and done.stdout == b""
    assert done.stderr.decode("utf-8") == "trailgrep: %s must be %s\n" % (variable, accepted)
    assert not (tmp_path / "data").exists()


def test_the_engine_module_is_the_loaded_one_again_after_those_tests():
    """Last in this file: the tests above set the engine module aside. The one every
    other module holds is back, so nothing later runs against a second copy."""
    engine = importlib.import_module("trailgrep.engine")
    assert engine is sys.modules["trailgrep.engine"] is importlib.import_module("trailgrep").engine
    assert engine.INDEX_PREFIX == "trailgrep-"
    from trailgrep.engine import fake
    assert fake.INDEX_PREFIX is engine.INDEX_PREFIX
