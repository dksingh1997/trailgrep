"""Settings (environment, YAML file, flags) with their validation messages, and the
`serve` command with a stand-in for the socket server."""

import errno
import importlib
import io
import os

import pytest
from server_testlib import PASSWORD, SECRET_KEY, Client

from trailgrep.api.routes import REQUIRED, RoutesMissing, load_all
from trailgrep.api.router import Router
from trailgrep.server import App, Config, ConfigError, load_config, main
from trailgrep.server.config import SETTINGS, from_mapping, settings_markdown, split_listen
from trailgrep.server.main import startup_lines


def _problems(env=None, path=None, overrides=None):
    with pytest.raises(ConfigError) as caught:
        load_config(env or {}, path, overrides)
    return caught.value


# --------------------------------------------------------------------------- reading


def test_defaults(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = load_config({})
    assert isinstance(config, Config)
    assert config["listen"] == "127.0.0.1:8280" and (config.host, config.port) == (
        "127.0.0.1", 8280)
    assert config["engine"] == "chunk", "Trailgrep's own engine: no service to start"
    assert config["engine_url"] == str(tmp_path / "trailgrep-data" / "chunks")
    assert config["public_url"] == "http://127.0.0.1:8280" and config.secure is False
    assert config["data_dir"] == str(tmp_path / "trailgrep-data")  # docs/spec/cli.md
    assert config.db_path == str(tmp_path / "trailgrep-data" / "trailgrep.db")
    assert config["objstore_url"] == "file://" + str(tmp_path / "trailgrep-data" / "objects")
    assert config["scheduler"] is True and config["trust_proxy"] is False
    assert config["max_body_bytes"] == 32 * 1024 * 1024
    assert set(config) == set(SETTINGS)
    assert config.sources["listen"] == "default"


def test_the_engine_when_none_is_named_keeps_its_indexes_with_the_data(tmp_path):
    """Trailgrep's own engine is used when none is named. Its indexes are in `chunks`
    in the data folder, or where `engine_url` says: another folder, or a bucket."""
    config = load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "d")})
    assert (config["engine"], config["engine_url"]) == ("chunk", str(tmp_path / "d" / "chunks"))
    assert config.sources["engine"] == "default" == config.sources["engine_url"]
    assert config.notices == [] and not (tmp_path / "d").exists()
    placed = load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "d"),
                          "TRAILGREP_ENGINE_URL": "s3://example-logs/index/"})
    assert (placed["engine"], placed["engine_url"]) == ("chunk", "s3://example-logs/index")
    moved = load_config({"TRAILGREP_ENGINE_URL": str(tmp_path / "elsewhere")})
    assert moved["engine_url"] == str(tmp_path / "elsewhere")
    assert moved.sources["engine_url"] == "TRAILGREP_ENGINE_URL"
    service = load_config({"TRAILGREP_ENGINE": "quickwit"})
    assert (service["engine"], service["engine_url"]) == ("quickwit", "http://127.0.0.1:7280")


def test_the_environment_sets_values_with_their_types(tmp_path):
    config = load_config({
        "TRAILGREP_DATA_DIR": str(tmp_path / "d"), "TRAILGREP_LISTEN": "0.0.0.0:9000",
        "TRAILGREP_ENGINE": "quickwit",
        "TRAILGREP_ENGINE_URL": "http://quickwit.example.com:7280/",
        "TRAILGREP_SCHEDULER": "off", "TRAILGREP_TRUST_PROXY": "YES",
        "TRAILGREP_REQUEST_TIMEOUT": "45", "TRAILGREP_WORKSPACE_NAME": "Example SOC",
        "TRAILGREP_OBJSTORE_URL": "s3://example-logs/raw", "TRAILGREP_ACCESS_LOG": " "})
    assert config.host == "0.0.0.0" and config.port == 9000
    assert config["public_url"] == "http://127.0.0.1:9000"  # a wildcard is not an address
    assert config["engine_url"] == "http://quickwit.example.com:7280"
    assert config["scheduler"] is False and config["trust_proxy"] is True
    assert config["request_timeout"] == 45 and config["workspace_name"] == "Example SOC"
    assert config["objstore_url"] == "s3://example-logs/raw"
    assert config["access_log"] is True  # a blank variable counts as not set
    assert config.sources["listen"] == "TRAILGREP_LISTEN"


def test_file_then_environment_then_flags(tmp_path):
    path = tmp_path / "trailgrep.yaml"
    path.write_text("listen: 127.0.0.1:1111\nworkspace-name: From File\n"
                    "TRAILGREP_GZIP_MIN_BYTES: 2048\nscheduler: false\n")
    env = {"TRAILGREP_CONFIG": str(path), "TRAILGREP_DATA_DIR": str(tmp_path / "d")}
    from_file = load_config(env)
    assert from_file["listen"] == "127.0.0.1:1111" and from_file["scheduler"] is False
    assert from_file["workspace_name"] == "From File" and from_file["gzip_min_bytes"] == 2048
    assert from_file.sources["listen"] == "config file"

    with_env = load_config(dict(env, TRAILGREP_LISTEN="127.0.0.1:2222"))
    assert with_env["listen"] == "127.0.0.1:2222"
    with_flag = load_config(dict(env, TRAILGREP_LISTEN="127.0.0.1:2222"),
                            overrides={"listen": "127.0.0.1:3333", "public_url": None})
    assert with_flag["listen"] == "127.0.0.1:3333"
    assert with_flag.sources["listen"] == "command line"
    assert load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "d")}, str(path))["listen"] == \
        "127.0.0.1:1111"


def test_https_public_url_and_ipv6_listen(tmp_path):
    config = from_mapping({"data_dir": str(tmp_path), "listen": "[::1]:8443",
                           "public_url": "https://siem.example.com/"})
    assert (config.host, config.port) == ("::1", 8443)
    assert config["public_url"] == "https://siem.example.com" and config.secure is True
    assert from_mapping({"data_dir": str(tmp_path), "listen": "[::]:8280"})[
        "public_url"] == "http://127.0.0.1:8280"
    assert from_mapping(config) is config
    assert config.to_public()["listen"] == "[::1]:8443"


def test_split_listen():
    assert split_listen("localhost:80") == ("localhost", 80)
    for bad in ("8280", ":8280", "host:", "host:port", "host:70000", "[127.0.0.1]:80",
                "bad host:80", "a/b:80"):
        with pytest.raises(ValueError):
            split_listen(bad)


# --------------------------------------------------------------------------- validation


@pytest.mark.parametrize("env, words", [
    ({"TRAILGREP_LISTEN": "8280"}, "listen (TRAILGREP_LISTEN) is not usable ('8280'): use host:port"),
    ({"TRAILGREP_LISTEN": "localhost:99999"}, "the port must be between 0 and 65535"),
    ({"TRAILGREP_ENGINE": "quickwit", "TRAILGREP_ENGINE_URL": "quickwit:7280"},
     "engine_url (TRAILGREP_ENGINE_URL) must be an http:// or https:// URL"),
    ({"TRAILGREP_ENGINE_URL": "http://127.0.0.1:7280"},
     "No engine is named, and the engine that is used then is Trailgrep's own (chunk). To "
     "use the service at that address, name its engine: TRAILGREP_ENGINE=quickwit"),
    ({"TRAILGREP_ENGINE": "chunk", "TRAILGREP_ENGINE_URL": "http://127.0.0.1:7280"},
     "must be a folder or a bucket, because the chunk engine keeps its indexes in one"),
    ({"TRAILGREP_PUBLIC_URL": "ftp://example.com"}, "public_url (TRAILGREP_PUBLIC_URL) must be"),
    ({"TRAILGREP_SCHEDULER": "maybe"}, "scheduler (TRAILGREP_SCHEDULER) must be true or false"),
    ({"TRAILGREP_MAX_BODY_BYTES": "lots"}, "max_body_bytes (TRAILGREP_MAX_BODY_BYTES) must be a "
                                        "whole number"),
    ({"TRAILGREP_REQUEST_TIMEOUT": "0"}, "request_timeout (TRAILGREP_REQUEST_TIMEOUT) must be at "
                                      "least 1"),
    ({"TRAILGREP_OBJSTORE_URL": "ftp://bucket"}, "must start with file://, s3://, gs:// or az://"),
    ({"TRAILGREP_OBJSTORE_URL": "file://relative"}, "must look like file:///absolute/folder"),
    ({"TRAILGREP_OBJSTORE_URL": "s3://"}, "needs a bucket or container name"),
    ({"TRAILGREP_QUERY_MAX_SCAN": "10", "TRAILGREP_QUERY_MAX_SCAN_LIMIT": "5"},
     "query_max_scan (10) cannot be larger than query_max_scan_limit (5)"),
    ({"TRAILGREP_ADMIN_API_KEY": "hunter2"}, "TRAILGREP_ADMIN_API_KEY must be tgk_ followed by 32"),
    ({"TRAILGREP_SECRET_KEY": "short"}, "TRAILGREP_SECRET_KEY is too short"),
    ({"TRAILGREP_WEB_DIR": "/nonexistent/web"}, "web_dir /nonexistent/web is not a folder"),
])
def test_one_bad_setting_gets_one_plain_message(env, words):
    error = _problems(env)
    assert len(error.problems) == 1 and words in error.problems[0]
    assert str(error) == error.problems[0]
    assert "Traceback" not in str(error)


@pytest.mark.parametrize("name", ["request_timeout", "search_timeout_seconds",
                                  "commit_timeout_secs", "lease_timeout"])
def test_a_wait_no_machine_can_make_is_refused_at_the_start(name):
    """A wait of 99999999999999999999 seconds was taken as given. The server started, and
    with such a `request_timeout` it dropped every connection: setting the timeout of a
    socket to it raises OverflowError, once for each request, in the log only."""
    variable = "TRAILGREP_" + name.upper()
    error = _problems({variable: "99999999999999999999"})
    assert len(error.problems) == 1
    assert ("%s (%s) cannot be more than 31536000, a year of seconds" % (name, variable)
            in error.problems[0])
    assert "Traceback" not in str(error)
    load_config({variable: "31536000"}, None, None)  # the longest wait is accepted


def test_a_bad_secret_is_not_echoed():
    error = _problems({"TRAILGREP_ADMIN_API_KEY": "hunter2-not-a-key", "TRAILGREP_SECRET_KEY": "pw"})
    assert "hunter2" not in str(error) and "'pw'" not in str(error)


def test_every_problem_is_listed_at_once(tmp_path):
    path = tmp_path / "trailgrep.yaml"
    path.write_text("listen: nowhere\nscheduler: sometimes\nretention: 30\n"
                    "secret_key: do-not-keep-this-here\nadmin-api-key: tgk_x\n")
    error = _problems({"TRAILGREP_ENGINE": "quickwit", "TRAILGREP_ENGINE_URL": "nope"},
                      str(path))
    text = str(error)
    assert text.startswith("6 settings need fixing:\n  - ")
    assert "unknown setting 'retention'" in text and "known settings: access_log" in text
    assert "secret_key does not belong in the config file; set TRAILGREP_SECRET_KEY" in text
    assert "admin-api-key does not belong in the config file" in text
    assert "listen (config file) is not usable" in text
    assert "scheduler (config file) must be true or false" in text
    assert "engine_url (TRAILGREP_ENGINE_URL)" in text
    assert "do-not-keep-this-here" not in text


def test_config_file_problems(tmp_path):
    missing = _problems(path=str(tmp_path / "none.yaml"))
    assert "cannot be read" in str(missing)
    broken = tmp_path / "broken.yaml"
    broken.write_text("listen: [unclosed\n")
    assert "is not valid YAML" in str(_problems(path=str(broken)))
    listing = tmp_path / "list.yaml"
    listing.write_text("- a\n- b\n")
    assert "must hold settings as `name: value` lines" in str(_problems(path=str(listing)))
    empty = tmp_path / "empty.yaml"
    empty.write_text("# nothing yet\n")
    assert load_config({"TRAILGREP_DATA_DIR": str(tmp_path)}, str(empty))["listen"]


def test_data_dir_must_not_be_a_file_and_unknown_overrides_are_refused(tmp_path):
    taken = tmp_path / "taken"
    taken.write_text("x")
    assert "exists but is a file" in str(_problems({"TRAILGREP_DATA_DIR": str(taken)}))
    assert "unknown setting 'colour'" in str(_problems(overrides={"colour": "blue"}))


def test_the_settings_table_lists_every_variable():
    table = settings_markdown()
    for name in SETTINGS:
        assert "`TRAILGREP_%s`" % name.upper() in table
    assert table.splitlines()[0] == "| Variable | Default | Meaning |"


# --------------------------------------------------------------------------- the command


def _run(argv, env, serve=None, **more):
    out = io.StringIO()
    calls = []

    def fake_serve(app, ready):
        calls.append(app)
        ready(None)
    code = main(argv, env, out, serve or fake_serve, **more)
    return code, out.getvalue(), calls


def _env(tmp_path, **more):
    env = {"TRAILGREP_DATA_DIR": str(tmp_path / "data"), "TRAILGREP_SECRET_KEY": SECRET_KEY}
    env.update(more)
    return env


def test_serve_prints_the_url_and_how_to_create_the_first_admin(tmp_path):
    code, text, calls = _run(["serve", "--listen", "127.0.0.1:9999"], _env(tmp_path))
    assert code == 0 and len(calls) == 1
    assert isinstance(calls[0], App) and calls[0].config.port == 9999
    assert text.startswith("Trailgrep is running at http://127.0.0.1:9999\n")
    assert "Setup is not finished: no person can sign in yet." in text
    assert "Open http://127.0.0.1:9999/#/setup to create the first administrator." in text
    # Without an admin API key the first administrator is made on the machine itself.
    assert "The page must be opened on this machine (http://127.0.0.1:9999/#/setup)." in text
    assert "TRAILGREP_ADMIN_API_KEY" in text
    # No command with a password in it: not in a banner, a shell history or a log.
    assert "curl" not in text and "password" not in text
    assert "TRAILGREP_SECRET_KEY is not set" not in text
    assert text.endswith("Trailgrep stopped.\n")


def test_serve_is_the_default_command_and_flags_win(tmp_path):
    code, text, calls = _run(["--no-scheduler", "--public-url", "https://siem.example.com",
                              "--engine", "quickwit", "--engine-url",
                              "http://127.0.0.1:7999"], _env(tmp_path))
    assert code == 0 and calls[0].config["scheduler"] is False
    assert calls[0].config["engine_url"] == "http://127.0.0.1:7999"
    assert "Trailgrep is running at https://siem.example.com" in text


def test_after_setup_the_first_run_help_is_gone(tmp_path):
    def sign_up_then_report(app, ready):
        assert Client(app).setup(password=PASSWORD).status == 201
        ready(None)
    code, text, _ = _run(["serve"], _env(tmp_path), sign_up_then_report)
    assert code == 0 and "Setup is not finished" not in text
    assert "Trailgrep is running at" in text


def test_a_missing_secret_key_is_said_at_startup(tmp_path):
    code, text, _ = _run(["serve"], {"TRAILGREP_DATA_DIR": str(tmp_path / "data")})
    assert code == 0
    assert "TRAILGREP_SECRET_KEY is not set, so credentials cannot be saved yet" in text


def test_the_bootstrap_key_alone_is_not_set_up(tmp_path):
    """The service user of `TRAILGREP_ADMIN_API_KEY` is not a person. With only that user
    the install still needs its first administrator, and the banner says the setup page
    will ask for the key. The key itself is never printed."""
    env = _env(tmp_path, TRAILGREP_ADMIN_API_KEY="tgk_" + "cd" * 16)
    code, text, calls = _run(["serve"], env)
    assert code == 0 and len(calls) == 1
    assert "tgk_" + "cd" * 16 not in text
    assert "Setup is not finished: no person can sign in yet." in text
    assert "Open http://127.0.0.1:8280/#/setup to create the first administrator." in text
    assert "The page will ask for the admin API key of this install" in text
    assert "must be opened on this machine" not in text
    assert "curl" not in text and "password" not in text

    def add_a_person(app, ready):
        made = Client(app, key="tgk_" + "cd" * 16).post("/v1/users", {
            "username": "you@example.com", "password": PASSWORD, "roles": ["admin"]})
        assert made.status == 201
        ready(None)
    code, text, _ = _run(["serve"], env, add_a_person)
    assert code == 0 and "Setup is not finished" not in text


def test_the_banner_warns_when_setup_is_open_to_any_address(tmp_path):
    env = _env(tmp_path, TRAILGREP_SETUP_FROM_ANYWHERE="true", TRAILGREP_LISTEN="0.0.0.0:8280")
    code, text, _ = _run(["serve"], env)
    assert code == 0 and "Setup is not finished" in text
    assert ("TRAILGREP_SETUP_FROM_ANYWHERE is on and no admin API key is set, so whoever "
            "reaches this address first becomes the administrator.") in text
    assert "must be opened on this machine" not in text
    # With a key the key decides, whatever the other setting says.
    env["TRAILGREP_ADMIN_API_KEY"] = "tgk_" + "ef" * 16
    code, text, _ = _run(["serve"], env)
    assert "The page will ask for the admin API key" in text
    assert "whoever reaches this address first" not in text


def test_bad_settings_stop_the_start_with_exit_code_2(tmp_path):
    code, text, calls = _run(["serve", "--listen", "nowhere"], _env(tmp_path))
    assert code == 2 and calls == []
    assert text.startswith("Trailgrep cannot start. listen (command line) is not usable")
    assert "Traceback" not in text
    code, text, _ = _run(["serve"], _env(tmp_path, TRAILGREP_LISTEN="x",
                                         TRAILGREP_ENGINE="quickwit", TRAILGREP_ENGINE_URL="y"))
    assert code == 2 and "2 settings need fixing:" in text


def test_check_validates_and_lists_the_settings(tmp_path):
    code, text, calls = _run(["check"], _env(tmp_path, TRAILGREP_WORKSPACE_NAME="Example SOC"))
    assert code == 0 and calls == []
    assert text.startswith("The settings are valid.\n")
    assert "  workspace_name = Example SOC (TRAILGREP_WORKSPACE_NAME)" in text
    assert SECRET_KEY not in text
    assert not (tmp_path / "data").exists()  # checking creates nothing


def test_an_address_that_cannot_be_bound_is_explained(tmp_path):
    def taken(app, ready):
        raise OSError(48, "Address already in use")
    code, text, _ = _run(["serve"], _env(tmp_path), taken)
    assert code == 1
    assert "Trailgrep cannot listen on 127.0.0.1:8280: Address already in use." in text
    assert "--listen" in text and "Traceback" not in text


def test_an_app_that_cannot_be_built_is_explained(tmp_path):
    def broken(config, env=None):
        raise RuntimeError("the database is locked")
    code, text, calls = _run(["serve"], _env(tmp_path), app_factory=broken)
    assert code == 1 and calls == []
    assert text == "Trailgrep cannot start: the database is locked\n"


def test_unknown_flags_and_help_do_not_start_anything(tmp_path, capsys):
    code, _, calls = _run(["serve", "--frobnicate"], _env(tmp_path))
    assert code == 2 and calls == []
    code, _, calls = _run(["--help"], _env(tmp_path))
    assert code == 0 and calls == []
    assert "Run the Trailgrep API server" in capsys.readouterr().out


def test_startup_lines_name_route_modules_that_failed(app):
    app.route_report["broken"] = "ImportError: nope"
    assert any("failed to load and were skipped: broken" in line
               for line in startup_lines(app))


# --------------------------------------------------------------------------- loading


def test_load_all_registers_the_three_core_route_modules():
    report = load_all(Router())
    for name in ("core", "auth", "admin"):
        assert report.get(name) == "ok", report


def test_the_app_builds_with_every_route_and_service_in_the_tree(tmp_path):
    from server_testlib import make_app
    logs = []
    app = make_app(tmp_path, logs, route_modules=None, service_modules=None)
    try:
        for name in ("core", "auth", "admin"):
            assert app.route_report[name] == "ok"
        assert Client(app).get("/healthz").status == 200
        assert Client(app).setup(password=PASSWORD).status == 201
        assert set(app.services) == {entry.name for entry in app.service_entries}
    finally:
        app.close()


def test_a_folder_of_route_modules_that_cannot_be_listed_stops_the_start(tmp_path, monkeypatch):
    # The operating system refuses the listing: wrong permissions after an upgrade, no
    # file handle to be had. `pkgutil` answers that with no modules and no error, as the
    # import system does, and the server used to start with no endpoint at all: it said
    # that it was running and answered 404 "No such endpoint" to setup and sign-in.
    from trailgrep.api import routes
    folder = os.path.abspath(routes.__path__[0])
    real = os.listdir

    def refused(path="."):
        if os.path.abspath(str(path)) == folder:
            raise PermissionError(errno.EPERM, "Operation not permitted", path)
        return real(path)

    monkeypatch.setattr(os, "listdir", refused)
    with pytest.raises(RoutesMissing) as caught:
        load_all(Router())
    assert str(caught.value) == ("No route module was found, so the server would have no "
                                 "endpoint at all: %s cannot be read (Operation not "
                                 "permitted)." % routes.__path__[0])

    code, text, calls = _run(["serve"], _env(tmp_path))
    assert code == 1 and calls == []
    assert text.startswith("Trailgrep cannot start: No route module was found")
    assert "Operation not permitted" in text and "Traceback" not in text


def test_a_package_without_route_modules_stops_the_start(tmp_path, monkeypatch):
    from trailgrep.api import routes
    monkeypatch.setattr(routes, "__path__", [str(tmp_path)])
    with pytest.raises(RoutesMissing) as caught:
        load_all(Router())
    assert "%s holds no route module" % tmp_path in str(caught.value)


def test_a_route_module_the_server_cannot_do_without_stops_the_start(tmp_path, monkeypatch):
    real = importlib.import_module

    def without(which):
        def load(name, package=None):
            if name == "trailgrep.api.routes." + which:
                raise ImportError("%s.py cannot be read" % which)
            return real(name, package)
        return load

    # One feature that does not load is skipped and reported, as before.
    monkeypatch.setattr(importlib, "import_module", without("reports"))
    logs = []
    report = load_all(Router(), logs.append)
    assert report["reports"] == "ImportError: reports.py cannot be read"
    assert [name for name, state in report.items() if state != "ok"] == ["reports"]
    assert any("trailgrep.api.routes.reports was skipped" in line for line in logs)

    # Liveness and sign-in are not features to go without: the process would look
    # alive, or nobody could sign in or set the server up.
    assert REQUIRED == ("auth", "core")
    for name in REQUIRED:
        monkeypatch.setattr(importlib, "import_module", without(name))
        with pytest.raises(RoutesMissing) as caught:
            load_all(Router())
        assert str(caught.value) == ("A route module that every use of the server needs "
                                     "did not load: %s (ImportError: %s.py cannot be "
                                     "read)." % (name, name))

    monkeypatch.setattr(importlib, "import_module", without("auth"))
    code, text, calls = _run(["serve"], _env(tmp_path))
    assert code == 1 and calls == []
    assert text == ("Trailgrep cannot start: A route module that every use of the server "
                    "needs did not load: auth (ImportError: auth.py cannot be read).\n")


def test_the_app_has_the_attributes_of_the_server_contract(app):
    for name in ("config", "store", "engine", "auth", "access", "services", "router",
                 "scheduler", "now", "log", "service", "audit", "record_usage", "query",
                 "handle"):
        assert hasattr(app, name), name
    assert app.access is app.auth.access
    assert isinstance(app.now(), float)
    with pytest.raises(Exception) as caught:
        app.service("detect")
    assert caught.value.status == 503 and caught.value.code == "service_unavailable"
    assert "detect service is not running" in caught.value.message


# ------------------------------------------- the check of past data after a feed refresh


def test_the_threat_intel_check_settings_have_the_defaults_the_rule_engine_assumes():
    from trailgrep.detect import service as detect
    config = load_config({})
    assert config["detect_threat_intel_hunt"] is True
    assert config["detect_threat_intel_hunt_days"] == detect.DEFAULT_THREAT_HUNT_DAYS == 30
    assert config["detect_threat_intel_open_alerts"] is False
    assert [SETTINGS[name][0] for name in (
        "detect_threat_intel_hunt", "detect_threat_intel_hunt_days",
        "detect_threat_intel_open_alerts")] == ["bool", "int", "bool"]


def test_the_threat_intel_check_settings_are_read_and_checked(tmp_path):
    config = load_config({"TRAILGREP_DETECT_THREAT_INTEL_HUNT": "off",
                          "TRAILGREP_DETECT_THREAT_INTEL_HUNT_DAYS": "7",
                          "TRAILGREP_DETECT_THREAT_INTEL_OPEN_ALERTS": "yes"})
    assert config["detect_threat_intel_hunt"] is False
    assert config["detect_threat_intel_hunt_days"] == 7
    assert config["detect_threat_intel_open_alerts"] is True
    assert config.sources["detect_threat_intel_hunt_days"] == \
        "TRAILGREP_DETECT_THREAT_INTEL_HUNT_DAYS"

    path = tmp_path / "trailgrep.yaml"
    path.write_text("detect_threat_intel_hunt_days: 14\ndetect_threat_intel_open_alerts: true\n")
    config = load_config({}, str(path))
    assert config["detect_threat_intel_hunt_days"] == 14
    assert config["detect_threat_intel_open_alerts"] is True

    problems = _problems({"TRAILGREP_DETECT_THREAT_INTEL_HUNT": "sometimes",
                          "TRAILGREP_DETECT_THREAT_INTEL_HUNT_DAYS": "0",
                          "TRAILGREP_DETECT_THREAT_INTEL_OPEN_ALERTS": "2"}).problems
    assert problems == [
        "detect_threat_intel_hunt (TRAILGREP_DETECT_THREAT_INTEL_HUNT) must be true or false, "
        "not 'sometimes'",
        "detect_threat_intel_hunt_days (TRAILGREP_DETECT_THREAT_INTEL_HUNT_DAYS) must be at "
        "least 1",
        "detect_threat_intel_open_alerts (TRAILGREP_DETECT_THREAT_INTEL_OPEN_ALERTS) must be "
        "true or false, not '2'"]
    assert "must be a whole number" in str(_problems(
        {"TRAILGREP_DETECT_THREAT_INTEL_HUNT_DAYS": "2.5"}))


def test_the_rule_engine_reads_the_threat_intel_settings_the_loader_gives(tmp_path):
    """The names declared here are the names `DetectService` asks the settings for."""
    from server_testlib import make_app
    app = make_app(tmp_path, config={"detect_threat_intel_hunt": False,
                                     "detect_threat_intel_hunt_days": 7,
                                     "detect_threat_intel_open_alerts": True},
                   service_modules=None)
    try:
        detect = app.service("detect")
        assert detect.threat_hunt is False and detect.threat_hunt_days == 7
        assert detect.threat_hunt_opens is True
    finally:
        app.close()
    app = make_app(tmp_path / "defaults", service_modules=None)
    try:
        detect = app.service("detect")
        assert (detect.threat_hunt, detect.threat_hunt_days, detect.threat_hunt_opens) == (
            True, 30, False)
    finally:
        app.close()


# ----------------------------------------------------- the index prefix in the engine


def test_the_index_prefix_is_a_setting_read_from_the_environment_only(tmp_path):
    from trailgrep import engine
    from trailgrep.server.config import ENVIRONMENT_ONLY
    assert SETTINGS["engine_index_prefix"][1] == engine.DEFAULT_INDEX_PREFIX == "trailgrep-"
    assert "engine_index_prefix" in ENVIRONMENT_ONLY
    config = load_config({})
    assert config["engine_index_prefix"] == "trailgrep-"
    assert config.sources["engine_index_prefix"] == "default"
    config = load_config({engine.PREFIX_VARIABLE: "qs3-"})
    assert config["engine_index_prefix"] == "qs3-"
    assert config.sources["engine_index_prefix"] == "TRAILGREP_ENGINE_INDEX_PREFIX"

    # Not from the file, and not from a command line: neither reaches the ingest worker
    # processes or the `trailgrep` command.
    path = tmp_path / "trailgrep.yaml"
    path.write_text("engine_index_prefix: acme-prod-\n")
    said = str(_problems({}, str(path)))
    assert "cannot be set in the config file" in said
    assert "set TRAILGREP_ENGINE_INDEX_PREFIX in the environment instead" in said
    said = str(_problems(overrides={"engine_index_prefix": "acme-prod-"}))
    assert "engine_index_prefix cannot be set here" in said
    # Saying again what the environment says is not a change.
    assert from_mapping({"engine_index_prefix": "trailgrep-"})["engine_index_prefix"] == "trailgrep-"
    assert load_config({engine.PREFIX_VARIABLE: "qs3-"}, None, {
        "engine_index_prefix": "qs3-"})["engine_index_prefix"] == "qs3-"


@pytest.mark.parametrize("value", ["Acme-", "acme", "-acme-", "a" * 32 + "-", "acme_prod-",
                                   "9lives-", "-"])
def test_a_malformed_index_prefix_is_reported_in_the_engines_own_words(value):
    from trailgrep import engine
    with pytest.raises(ValueError) as wanted:
        engine.index_prefix_from({engine.PREFIX_VARIABLE: value})
    problems = _problems({engine.PREFIX_VARIABLE: value, "TRAILGREP_LISTEN": "8280"}).problems
    assert str(wanted.value) in problems
    assert len(problems) == 2, "reported with the other faults, not instead of them"


@pytest.mark.parametrize("value", ["a-", "acme-prod-", "qs3-", "a" * 31 + "-"])
def test_a_well_formed_index_prefix_is_accepted(value):
    assert load_config({"TRAILGREP_ENGINE_INDEX_PREFIX": value})["engine_index_prefix"] == value


def test_status_says_which_index_prefix_the_engine_client_uses(app, admin, monkeypatch):
    import trailgrep.engine
    found = admin.get("/v1/status").json_body()["engine"]
    assert found["index_prefix"] == trailgrep.engine.INDEX_PREFIX
    assert found["url"] == app.config["engine_url"]
    monkeypatch.setattr(trailgrep.engine, "INDEX_PREFIX", "qs3-")
    assert admin.get("/v1/status").json_body()["engine"]["index_prefix"] == "qs3-"
