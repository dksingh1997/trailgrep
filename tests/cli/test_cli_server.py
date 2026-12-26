"""`serve`, `doctor`, `demo`, `mcp` and `bench`."""

import inspect
import io
import json
import os

import pytest
from cli_testlib import (API_URL, REPO, Cli, Scripted, denied_cli, one_error, refused,
                         session)

# ----------------------------------------------------------------------------- serve


def serve_cli(tmp_path, code=0, lines=("Trailgrep is running at http://127.0.0.1:8280\n",)):
    calls = []

    def serve_main(argv, env=None, out=None):
        calls.append({"argv": list(argv), "env": dict(env)})
        for line in lines:
            out.write(line)
        out.flush()
        return code

    cli = Cli(tmp_path, serve_main=serve_main)
    cli.calls = calls
    return cli


def test_serve_starts_the_server_with_the_settings(tmp_path):
    cli = serve_cli(tmp_path)
    result = cli.ok("serve")
    assert result.out == "Trailgrep is running at http://127.0.0.1:8280\n" and result.err == ""
    # Nothing was given as a flag, so the server decides: its environment, then its file.
    assert cli.calls[0]["argv"] == ["serve", "--data-dir", cli.data_dir]
    assert cli.calls[0]["env"]["TRAILGREP_SECRET_KEY"] == cli.env["TRAILGREP_SECRET_KEY"]

    cli.ok("serve", "--listen", "127.0.0.1:9000", "--no-workers", "--engine", "quickwit",
           "--engine-url", "http://127.0.0.1:7999")
    assert cli.calls[1]["argv"] == ["serve", "--data-dir", cli.data_dir, "--engine-url",
                                    "http://127.0.0.1:7999", "--engine", "quickwit",
                                    "--listen", "127.0.0.1:9000", "--no-scheduler"]
    # The address of a service with no engine named is refused before anything starts.
    one_error(cli.run("serve", "--engine-url", "http://127.0.0.1:7999"), 2,
              "no engine is named", "--engine or TRAILGREP_ENGINE")
    assert len(cli.calls) == 2


def test_serve_runs_the_real_server_command_without_a_socket(tmp_path):
    from trailgrep.server.main import main as real_main
    served = []

    def serve_main(argv, env=None, out=None):
        return real_main(argv, env=env, out=out, serve=lambda app, ready: served.append(
            (app.config["listen"], app.config["scheduler"])) or ready(),
            app_factory=lambda config, env=None: cli.app_factory(config, env, lambda m: None))

    cli = Cli(tmp_path, serve_main=serve_main)
    result = cli.ok("serve", "--listen", "127.0.0.1:9001", "--no-workers")
    assert served == [("127.0.0.1:9001", False)]
    assert result.out.splitlines()[0] == "Trailgrep is running at http://127.0.0.1:9001"
    assert "Data     %s" % cli.data_dir in result.out


def test_serve_refuses_bad_settings_before_starting(tmp_path):
    cli = serve_cli(tmp_path)
    result = cli.run("serve", "--listen", "nope")
    one_error(result, 2, "The settings cannot be used", "listen", "host:port")
    assert cli.calls == [] and result.out == ""
    one_error(cli.run("serve", env={"TRAILGREP_MAX_BODY_BYTES": "lots"}), 2, "max_body_bytes")


def test_serve_reports_why_the_server_stopped(tmp_path):
    cli = serve_cli(tmp_path, code=1, lines=(
        "Trailgrep cannot listen on 127.0.0.1:8280: Address already in use. Choose another "
        "address with --listen or TRAILGREP_LISTEN.\n",))
    result = cli.run("serve")
    one_error(result, 1, "Trailgrep cannot listen on 127.0.0.1:8280: Address already in use",
              "--listen")
    assert result.out == ""
    silent = serve_cli(tmp_path / "other", code=1, lines=())
    one_error(silent.run("serve"), 1, "The server stopped with status 1")


# ---------------------------------------------------------------------------- doctor


def test_doctor_passes_when_everything_is_in_place(tmp_path):
    cli = Cli(tmp_path)
    result = cli.ok("doctor")
    lines = result.out.splitlines()
    assert [line.split()[0] for line in lines[:-1]] == ["ok"] * 9
    assert [" ".join(line.split()[1:3]) for line in lines[:2]] == \
        ["python %s" % ".".join(str(part) for part in __import__("sys").version_info[:3]),
         "pyyaml %s" % __import__("yaml").__version__]
    assert lines[5].split() == ["ok", "index", "prefix", "trailgrep-", "(the", "default)"]
    assert lines[6].split(None, 2) == [
        "ok", "engine", "answers at %s" % os.path.join(cli.data_dir, "chunks")]
    assert lines[-1] == "9 checks: 9 passed, 0 failed." and result.err == ""
    assert not os.path.exists(cli.data_dir)              # doctor does not create it
    shown = cli.ok("doctor", "--json").json()
    assert shown["ok"] is True
    assert [check["name"] for check in shown["checks"]] == [
        "python", "pyyaml", "data directory", "secret key", "settings", "index prefix",
        "engine", "object storage", "storage accounts"]


def test_doctor_fails_with_status_3_and_prints_the_fix(tmp_path):
    cli = Cli(tmp_path, engine_probe=lambda url: (False, "no answer from %s" % url))
    result = cli.run("doctor", "--engine", "quickwit", "--engine-url", "http://127.0.0.1:7999")
    one_error(result, 3, "1 check failed: engine.", "how to fix it")
    line = [text for text in result.out.splitlines() if text.startswith("FAIL")]
    assert len(line) == 1
    assert line[0].split(None, 2)[1] == "engine"
    assert "no answer from http://127.0.0.1:7999" in line[0]
    assert "Fix: Start the Quickwit node" in line[0] and "--engine-url" in line[0]
    assert result.out.splitlines()[-1] == "9 checks: 8 passed, 1 failed."
    shown = cli.run("doctor", "--json")
    assert shown.code == 3 and shown.json()["ok"] is False
    failed = [check for check in shown.json()["checks"] if not check["ok"]]
    assert [check["name"] for check in failed] == ["engine"] and failed[0]["fix"]


def test_doctor_checks_python_the_secret_key_and_the_data_directory(tmp_path):
    cli = Cli(tmp_path, python_version=(3, 8, 10))
    cli.env.pop("TRAILGREP_SECRET_KEY")
    (tmp_path / "data").write_text("a file where the folder should be")
    result = cli.run("doctor")
    one_error(result, 3, "4 checks failed: python, data directory, secret key, settings.",
              "how to fix them")
    failed = {line.split(None, 2)[1]: line for line in result.out.splitlines()
              if line.startswith("FAIL")}
    assert "3.8.10 is older than 3.9" in failed["python"]
    assert "Fix: Install Python 3.9 or newer" in failed["python"]
    assert "is a file, not a folder" in result.out and "--data-dir" in result.out
    assert "TRAILGREP_SECRET_KEY is not set" in result.out and "secrets.token_hex(32)" in result.out
    assert "exists but is a file" in failed["settings"]
    assert result.out.splitlines()[-1] == "7 checks: 3 passed, 4 failed."

    bad = Cli(tmp_path / "bad").run("doctor", env={"TRAILGREP_LISTEN": "nope"})
    one_error(bad, 3, "1 check failed: settings.")
    assert "listen" in bad.out and "trailgrep config show" in bad.out


def test_doctor_checks_the_configured_object_storage(tmp_path):
    probed = []

    def probe(url):
        probed.append(url)
        return False, "AccessDenied: not allowed to list the bucket"

    cli = Cli(tmp_path, store_probe=probe)
    env = {"TRAILGREP_OBJSTORE_URL": "s3://example-logs/trailgrep?region=us-east-1"}
    result = cli.run("doctor", env=env)
    one_error(result, 3, "1 check failed: object storage.")
    assert probed == ["s3://example-logs/trailgrep?region=us-east-1"]
    assert "s3://example-logs/trailgrep AccessDenied: not allowed to list the bucket" in result.out

    local = Cli(tmp_path / "local")
    env = {"TRAILGREP_OBJSTORE_URL": "file://%s" % (tmp_path / "objects")}
    assert "can be listed" in local.ok("doctor", env=env).out


def test_doctor_runs_the_access_checks_of_each_stored_storage_account(tmp_path):
    cli = Cli(tmp_path)
    logs = tmp_path / "logs"
    logs.mkdir()
    with session(cli) as client:
        client.storage_accounts.create({"name": "local logs", "type": "local",
                                        "path": str(logs)})
    good = cli.ok("doctor")
    assert "ok    storage account local logs" in good.out
    assert good.out.splitlines()[-1] == "9 checks: 9 passed, 0 failed."

    logs.rmdir()
    result = cli.run("doctor")
    one_error(result, 3, "1 check failed: storage account local logs.")
    line = [text for text in result.out.splitlines() if text.startswith("FAIL")][0]
    assert "storage account local logs" in line and "Fix: " in line


def test_doctor_asks_the_server_when_given_an_api_url(tmp_path):
    status = {"status": "ok", "version": "0.1.0",
              "engine": {"status": "down", "url": "http://quickwit.example.com:7280",
                         "error": "connection refused"},
              "store": {"secret_key_set": True}}

    def answer(method, path, query, body, headers):
        payload = status if path == "/v1/status" else {"items": [], "next": None}
        return 200, {"content-type": "application/json"}, json.dumps(payload).encode()

    cli = Cli(tmp_path, transport_factory=lambda url: answer)
    result = cli.run("doctor", "--api-url", API_URL, data_dir=False)
    one_error(result, 3, "1 check failed: engine.")
    assert "ok    server" in result.out and "%s answers, version 0.1.0" % API_URL in result.out
    assert "http://quickwit.example.com:7280 is down: connection refused" in result.out

    down = Cli(tmp_path / "down", transport_factory=lambda url: Scripted(
        (503, {"error": {"code": "unavailable", "message": "The server is starting."}})))
    unreachable = down.run("doctor", "--api-url", API_URL, data_dir=False)
    one_error(unreachable, 3, "1 check failed: server.")
    assert "The server is starting." in unreachable.out


# ------------------------------------------------------------------------------ demo


def test_demo_loads_the_sample_data_and_prints_the_url(tmp_path):
    import cli_fake_demo
    del cli_fake_demo.calls[:]
    cli = Cli(tmp_path, demo_module="cli_fake_demo")
    result = cli.ok("demo", "--size", "50MB")
    assert cli_fake_demo.calls == [{"action": "seed", "events": 50000, "data_dir": cli.data_dir}]
    lines = result.out.splitlines()
    assert lines[0] == "The demo data is loaded."
    assert "events   50000" in result.out and "alerts   3" in result.out
    assert "indexes  1" in result.out
    # Nobody can sign in yet, so the next step is the setup page.
    start = "Start the server with `trailgrep serve --data-dir %s`, " % cli.data_dir
    assert lines[-1] == start + ("open http://127.0.0.1:8280, and create the first "
                                 "administrator there.")
    assert cli.engine.index_exists("demo-cloud")
    # With an admin API key configured, the setup page asks for it.
    keyed = cli.ok("demo", "--size", "50MB",
                   env={"TRAILGREP_ADMIN_API_KEY": "tgk_" + "ab" * 16}).out.splitlines()
    assert keyed[-1] == start + ("open http://127.0.0.1:8280, and create the first "
                                 "administrator there (you will be asked for your admin "
                                 "API key).")
    assert "tgk_" not in "\n".join(keyed), "the key itself is never printed"
    # Once a person can sign in, there is nothing to set up.
    cli.ok("users", "create", "dana", "--admin", "--password-stdin",
           stdin="walnut tram Signal 88 orchard\n")
    ready = cli.ok("demo", "--size", "50MB").out.splitlines()
    assert ready[-1] == start + "then open http://127.0.0.1:8280"

    shown = cli.ok("demo", "--json").json()
    assert shown["url"] == "http://127.0.0.1:8280" and shown["events"] == 200000
    assert cli.ok("demo", "--remove").out == "Removed the demo data: 1 indexes, 12 rules.\n"


def test_demo_fails_when_the_generator_is_missing_or_stops(tmp_path):
    missing = Cli(tmp_path, demo_module="trailgrep.no_such_demo").run("demo")
    one_error(missing, 1, "The demo data is not part of this installation",
              "trailgrep.no_such_demo", "trailgrep ingest")
    assert missing.out == ""

    cli = Cli(tmp_path, demo_module="cli_fake_demo")
    stopped = cli.run("demo", "--size", "6GB")
    one_error(stopped, 1, "The demo data could not be loaded",
              "the engine refused the events: the disk is full", "trailgrep doctor")
    one_error(cli.run("demo", "--size", "huge"), 2, "--size")
    one_error(cli.run("demo", "--size", "10KB"), 2, "--size must be 1MB or more")


def test_demo_through_a_server_waits_until_the_data_is_ready(tmp_path):
    summary = {"events": 3000, "days": 7, "rules": 12, "alerts": {"total": 4}}
    transport = Scripted(
        (202, {"present": False, "state": "seeding", "summary": None,
               "progress": {"stage": "starting"}, "error": None}),
        (200, {"present": False, "state": "seeding", "summary": None,
               "progress": {"stage": "ingesting"}, "error": None}),
        (200, {"present": True, "state": "ready", "summary": summary, "progress": None,
               "error": None}))
    naps = []
    cli = Cli(tmp_path, transport_factory=lambda url: transport, sleep=naps.append)
    result = cli.run("demo", "--size", "3MB", "--api-url", API_URL, "--api-key", "tgk_x",
                     data_dir=False)
    assert result.code == 0, result.err
    assert [(call["method"], call["path"]) for call in transport.calls] == [
        ("POST", "/v1/demo/seed"), ("GET", "/v1/demo"), ("GET", "/v1/demo")]
    assert transport.calls[0]["body"] == {"events": 3000}
    assert naps == [2, 2]
    lines = result.out.splitlines()
    assert lines[0] == "The demo data is loaded."
    assert lines[-1] == "Open %s" % API_URL
    assert "alerts  4" in result.out

    gone = Scripted((200, {"removed": {"rules": 12, "alerts": 0}}))
    cli = Cli(tmp_path, transport_factory=lambda url: gone)
    removed = cli.run("demo", "--remove", "--api-url", API_URL, "--api-key", "tgk_x",
                      data_dir=False)
    assert (removed.code, removed.out) == (0, "Removed the demo data: 12 rules.\n")
    assert [(call["method"], call["path"]) for call in gone.calls] == [("DELETE", "/v1/demo")]

    # A server that says what stays behind: its sentence is printed, and only that, since
    # it names what was removed as well. `--json` passes the whole answer through.
    answer = {"removed": {"rules": 12, "indexes": 1},
              "left": [{"what": "_audit", "count": None,
                        "why": "An audit log is not edited."}],
              "line": "Demo data removed: 1 index, 12 rules. Its documents in the built-in "
                      "indexes _audit stay until the retention of each index removes them: "
                      "built-in indexes take no deletions."}
    gone = Scripted((200, answer))
    cli = Cli(tmp_path, transport_factory=lambda url: gone)
    removed = cli.run("demo", "--remove", "--api-url", API_URL, data_dir=False)
    assert (removed.code, removed.out) == (0, answer["line"] + "\n")
    assert "Removed the demo data" not in removed.out, "the counts are not said twice"
    as_json = cli.run("demo", "--remove", "--json", "--api-url", API_URL, data_dir=False)
    assert as_json.json() == answer


def test_demo_through_a_server_reports_what_the_server_says(tmp_path):
    failed = Scripted(
        (202, {"present": False, "state": "seeding", "summary": None, "progress": None,
               "error": None}),
        (200, {"present": False, "state": "failed", "summary": None, "progress": None,
               "error": "EngineError: the engine at http://127.0.0.1:7280 is not reachable."}))
    cli = Cli(tmp_path, transport_factory=lambda url: failed, sleep=lambda seconds: None)
    stopped = cli.run("demo", "--size", "3MB", "--api-url", API_URL, "--api-key", "tgk_x",
                      data_dir=False)
    one_error(stopped, 1, "The demo data could not be loaded", "is not reachable",
              "trailgrep doctor")
    assert stopped.out == ""

    small = cli.run("demo", "--size", "1MB", "--api-url", API_URL, data_dir=False)
    one_error(small, 2, "--size must be from 2MB to 2GB")
    refused(denied_cli(tmp_path), "demo")


def test_the_real_demo_module_takes_what_the_command_passes():
    demo = pytest.importorskip("trailgrep.demo")
    if not hasattr(demo, "seed"):
        pytest.skip("trailgrep.demo has no seed function yet")
    parameters = inspect.signature(demo.seed).parameters
    assert "events" in parameters and "progress" in parameters
    assert list(inspect.signature(demo.unseed).parameters) == ["app"]


def test_demo_with_the_real_generator_on_the_fake_engine(tmp_path):
    demo = pytest.importorskip("trailgrep.demo")
    if not hasattr(demo, "seed"):
        pytest.skip("trailgrep.demo has no seed function yet")
    cli = Cli(tmp_path)
    shown = cli.ok("demo", "--size", "1MB", "--json").json()
    assert shown["events"] > 500 and shown["url"] == "http://127.0.0.1:8280"
    indexes = [item["name"] for item in cli.ok("index", "list", "--json").json()["items"]]
    assert len(indexes) > 1
    assert cli.ok("status", "--json").json()["rules"]["active"] > 0
    removed = cli.ok("demo", "--remove").out
    assert removed.startswith("Demo data removed: ") and removed.count("\n") == 1
    assert " rules" in removed and "built-in indexes" in removed
    assert "stay until the retention of each index removes them" in removed
    assert cli.ok("demo", "--remove").out == "Removed the demo data: there was none.\n"
    # The built-in indexes (_audit, _detections, _usage) exist once something was recorded.
    left = cli.ok("index", "list", "--json").json()["items"]
    assert [item["name"] for item in left if not item["builtin"]] == ["main"]
    assert all(item["name"].startswith("_") for item in left if item["builtin"])


# ------------------------------------------------------------------------------- mcp


def test_mcp_forwards_messages_to_the_api_server_with_the_key(tmp_path):
    from trailgrep.mcp.stdio import main as real_main
    posted = []

    def post(url, body, headers, timeout):
        posted.append((url, json.loads(body.decode("utf-8")), headers))
        answer = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "run_query"}]}}
        return 200, {"content-type": "application/json"}, json.dumps(answer).encode("utf-8")

    def mcp_main(argv, **streams):
        return real_main(argv, post=post, **streams)

    cli = Cli(tmp_path, mcp_main=mcp_main)
    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    result = cli.ok("mcp", "--stdio", "--api-url", API_URL, "--api-key", "tgk_" + "a" * 32,
                    stdin=io.StringIO(request), data_dir=False)
    assert json.loads(result.out)["result"]["tools"] == [{"name": "run_query"}]
    url, message, headers = posted[0]
    assert url == API_URL + "/mcp" and message["method"] == "tools/list"
    assert headers["Authorization"] == "Bearer tgk_" + "a" * 32
    assert not os.path.exists(cli.data_dir)


def test_mcp_passes_its_options_on(tmp_path):
    calls = []

    def mcp_main(argv, **streams):
        calls.append((list(argv), sorted(streams)))
        return 0

    cli = Cli(tmp_path, mcp_main=mcp_main)
    cli.ok("mcp", "--http", "127.0.0.1:8281", env={"TRAILGREP_API_URL": API_URL,
                                                   "TRAILGREP_API_KEY": "tgk_env"}, data_dir=False)
    assert calls == [(["--http", "127.0.0.1:8281", "--api-url", API_URL, "--api-key", "tgk_env"],
                      ["environ", "stderr", "stdin", "stdout"])]


def test_mcp_fails_without_an_api_key(tmp_path):
    result = Cli(tmp_path).run("mcp", data_dir=False)
    one_error(result, 2, "trailgrep mcp: no API key", "TRAILGREP_API_KEY")
    assert result.out == ""
    one_error(Cli(tmp_path).run("mcp", "--api-url", "ftp://trailgrep.example.com", "--api-key",
                                "tgk_x", data_dir=False), 2, "trailgrep mcp:")


# ----------------------------------------------------------------------------- bench


def test_bench_runs_a_suite_with_its_options(tmp_path):
    calls = []
    cli = Cli(tmp_path, bench_root=REPO, bench_run=lambda name, argv: calls.append(
        (name, list(argv))) or 0)
    assert cli.ok("bench", "b1_ingest", "--data", "/data/bench", "--workers", "8").out == ""
    cli.ok("bench", "latency", "--data", "/data/bench")
    cli.ok("bench", "b0")
    assert calls == [("b1_ingest", ["--data", "/data/bench", "--workers", "8"]),
                     ("b4_latency", ["--data", "/data/bench"]), ("b0_correctness", [])]


def test_bench_fails_without_the_folder_for_an_unknown_suite_and_a_failed_run(tmp_path):
    missing = Cli(tmp_path, bench_root=str(tmp_path)).run("bench", "ingest")
    one_error(missing, 1, "no bench/harness folder was found", "source repository")
    assert missing.out == ""

    cli = Cli(tmp_path, bench_root=REPO, bench_run=lambda name, argv: 1)
    unknown = cli.run("bench", "speed")
    one_error(unknown, 2, "No benchmark suite is named speed", "b1_ingest")
    one_error(cli.run("bench", "ingest"), 1, "The benchmark b1_ingest stopped with status 1")
    one_error(cli.run("bench"), 2, "the following arguments are required: suite")

    def usage(name, argv):
        raise SystemExit(2)

    one_error(Cli(tmp_path, bench_root=REPO, bench_run=usage).run("bench", "ingest", "--nope"),
              2, "The benchmark b1_ingest stopped with status 2")
