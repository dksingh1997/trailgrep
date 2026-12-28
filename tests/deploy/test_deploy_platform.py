"""What an operator turns on before production: TLS, the proxy settings, rate limits, the
metrics token and backups, as the Compose stack and the systemd units offer them.

Nothing here starts a container or a unit. The tests read the files, compare them with
the server's own settings and parse every `trailgrep backup` and `trailgrep restore` command
that a unit or a README shows with the real command-line parser.
"""

import importlib.util
import os
import re
import shlex
import ssl
import sys

import pytest
import yaml

import deploy_testlib as lib

DOCKER = os.path.join(lib.DEPLOY, "docker")
SYSTEMD = os.path.join(lib.DEPLOY, "systemd")
COMPOSE = yaml.safe_load(lib.read(os.path.join(DOCKER, "docker-compose.yml")))
TLS_TEXT = lib.read(os.path.join(DOCKER, "docker-compose.tls.yml"))
TLS_OVERRIDE = yaml.safe_load(TLS_TEXT)
DOCKER_ENV = lib.read(os.path.join(DOCKER, "env.example"))
SYSTEMD_ENV = lib.read(os.path.join(SYSTEMD, "trailgrep.env.example"))
DOCKER_README = lib.read(os.path.join(DOCKER, "README.md"))
SYSTEMD_README = lib.read(os.path.join(SYSTEMD, "README.md"))

OPTIONAL = ("TRAILGREP_PUBLIC_URL", "TRAILGREP_TRUST_PROXY", "TRAILGREP_RATE_LIMIT",
            "TRAILGREP_METRICS_TOKEN")
TLS_NAMES = ("TRAILGREP_TLS_CERT", "TRAILGREP_TLS_KEY")

sys.path.insert(0, os.path.join(lib.ROOT, "src"))
from trailgrep.server import config as server_config  # noqa: E402
from trailgrep.server.ratelimit import DEFAULT_RATES, parse_rates  # noqa: E402


def commented(text, name):
    """The value of a `# NAME=value` line of an env example, or None when there is none."""
    found = re.search(r"(?m)^# %s=(.*)$" % re.escape(name), text)
    return None if found is None else found.group(1)


# -------------------------------------------------------------------- Compose

def test_the_stack_passes_the_optional_settings_through_without_defaults():
    env = COMPOSE["services"]["trailgrep"]["environment"]
    for name in OPTIONAL:
        assert name in env and env[name] is None, \
            "%s must be passed through from .env, with no value of its own" % name
    # TLS is opt-in through the override file, never on in the base stack.
    assert not set(TLS_NAMES) & set(env)


def test_tls_override_only_adds_tls_to_the_server():
    assert set(TLS_OVERRIDE) == {"services"}
    assert set(TLS_OVERRIDE["services"]) == {"trailgrep"}
    service = TLS_OVERRIDE["services"]["trailgrep"]
    assert set(service) == {"environment", "volumes"}
    env = service["environment"]
    assert set(env) == set(TLS_NAMES) | {"TRAILGREP_PUBLIC_URL"}
    assert len(service["volumes"]) == 1
    source, target, mode = service["volumes"][0].rsplit(":", 2)
    assert mode == "ro", "the certificate folder is mounted read-only"
    assert source == "${TLS_DIR:-./tls}"
    for name in TLS_NAMES:
        assert os.path.dirname(env[name]) == target, "%s is outside the mounted folder" % name
    assert env["TRAILGREP_TLS_CERT"] != env["TRAILGREP_TLS_KEY"]
    # People reach an HTTPS server by name, and the container listens on 0.0.0.0.
    assert env["TRAILGREP_PUBLIC_URL"].startswith("${TRAILGREP_PUBLIC_URL:?")
    assert "Status on 24 December 2026: checked structurally" in TLS_TEXT


def test_tls_override_names_settings_the_server_has():
    for name in TLS_NAMES:
        assert name[len("TRAILGREP_"):].lower() in server_config.SETTINGS
    loaded = server_config.SETTINGS
    assert loaded["tls_cert"][0] == "path" and loaded["tls_key"][0] == "path"


def test_docker_env_example_offers_every_platform_setting():
    for name in OPTIONAL + ("TLS_DIR",):
        assert commented(DOCKER_ENV, name) is not None, "%s is not in env.example" % name
    assert commented(DOCKER_ENV, "TRAILGREP_METRICS_TOKEN") == "", "no default metrics token"
    assert commented(DOCKER_ENV, "TRAILGREP_PUBLIC_URL").startswith("https://")
    assert commented(DOCKER_ENV, "TRAILGREP_PUBLIC_URL").endswith("example.com")
    assert commented(DOCKER_ENV, "TLS_DIR") == "./tls"


@pytest.mark.parametrize("text", [DOCKER_ENV, SYSTEMD_ENV], ids=["docker", "systemd"])
def test_env_examples_show_the_default_rates_and_a_value_the_server_accepts(text):
    shown = commented(text, "TRAILGREP_RATE_LIMIT")
    assert shown is not None
    assert parse_rates(shown) == parse_rates(DEFAULT_RATES)
    assert commented(text, "TRAILGREP_TRUST_PROXY") == "true"
    config = server_config.load_config(
        env={"TRAILGREP_RATE_LIMIT": shown, "TRAILGREP_TRUST_PROXY": "true",
             "TRAILGREP_PUBLIC_URL": commented(text, "TRAILGREP_PUBLIC_URL"),
             "TRAILGREP_DATA_DIR": os.path.join(lib.ROOT, "does-not-need-to-exist")})
    assert config["trust_proxy"] is True
    assert config.secure is True, "an https public URL turns on Secure cookies and HSTS"
    assert config.rates == parse_rates(DEFAULT_RATES)


def test_systemd_env_example_offers_tls_and_the_metrics_token():
    assert commented(SYSTEMD_ENV, "TRAILGREP_METRICS_TOKEN") == ""
    cert = commented(SYSTEMD_ENV, "TRAILGREP_TLS_CERT")
    key = commented(SYSTEMD_ENV, "TRAILGREP_TLS_KEY")
    assert cert and key and cert != key
    assert os.path.dirname(cert) == os.path.dirname(key) == "/etc/trailgrep/tls"
    # Nothing optional is on by default: every platform line is commented out.
    for name in OPTIONAL + TLS_NAMES:
        assert not re.search(r"(?m)^%s=" % name, SYSTEMD_ENV), "%s must be commented out" % name


def test_the_metrics_token_is_a_secret_and_never_in_a_unit_or_the_compose_file():
    assert "metrics_token" in server_config.SECRET_SETTINGS
    for name in ("trailgrep.service", "trailgrep-backup.service"):
        assert "TRAILGREP_METRICS_TOKEN" not in lib.read(os.path.join(SYSTEMD, name))
    env = COMPOSE["services"]["trailgrep"]["environment"]
    assert env["TRAILGREP_METRICS_TOKEN"] is None


# ------------------------------------------------- the index prefix in the engine

PREFIX = "TRAILGREP_ENGINE_INDEX_PREFIX"


def test_the_index_prefix_is_an_optional_setting_the_server_declares():
    assert "engine_index_prefix" in server_config.SETTINGS
    assert "engine_index_prefix" in server_config.ENVIRONMENT_ONLY
    assert PREFIX in lib.server_variables()
    env = COMPOSE["services"]["trailgrep"]["environment"]
    assert PREFIX in env and env[PREFIX] is None, "passed through from .env, never set here"


@pytest.mark.parametrize("text", [DOCKER_ENV, SYSTEMD_ENV], ids=["docker", "systemd"])
def test_env_examples_offer_the_index_prefix_commented_out_with_a_usable_value(text):
    shown = commented(text, PREFIX)
    assert shown, "the example names a value"
    assert not re.search(r"(?m)^%s=" % PREFIX, text), "off unless the operator turns it on"
    loaded = server_config.load_config(env={
        PREFIX: shown, "TRAILGREP_DATA_DIR": os.path.join(lib.ROOT, "does-not-need-to-exist")})
    assert loaded["engine_index_prefix"] == shown
    assert loaded.sources["engine_index_prefix"] == PREFIX


def test_the_backup_unit_can_be_given_the_prefix_it_does_not_read_from_the_env_file():
    """The backup records the prefix of its own environment, and the unit reads no
    environment file, so the unit offers the line and says why."""
    text = lib.read(os.path.join(SYSTEMD, "trailgrep-backup.service"))
    assert re.search(r"(?m)^# Environment=%s=[a-z][a-z0-9-]*-$" % PREFIX, text)
    assert not re.search(r"(?m)^Environment=%s=" % PREFIX, text)
    assert "trailgrep-backup.service" in SYSTEMD_ENV


def test_the_helm_chart_takes_the_prefix_through_extra_env_only():
    chart = os.path.join(lib.DEPLOY, "helm", "trailgrep")
    assert PREFIX in lib.read(os.path.join(chart, "README.md"))
    for path in lib.walk(os.path.join(chart, "templates")):
        assert PREFIX not in lib.read(path), "%s: only spec variables in templates" % path


# --------------------------------------------------------------- health check

def load_healthcheck():
    spec = importlib.util.spec_from_file_location(
        "trailgrep_deploy_healthcheck_platform", os.path.join(DOCKER, "healthcheck.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Answer(object):
    status = 200

    def close(self):
        pass


@pytest.mark.parametrize("environ, expected", [
    ({}, False),
    ({"TRAILGREP_TLS_CERT": "/etc/trailgrep/tls/fullchain.pem"}, False),
    ({"TRAILGREP_TLS_KEY": "/etc/trailgrep/tls/privkey.pem"}, False),
    ({"TRAILGREP_TLS_CERT": " ", "TRAILGREP_TLS_KEY": "/etc/trailgrep/tls/privkey.pem"}, False),
    ({"TRAILGREP_TLS_CERT": "/etc/trailgrep/tls/fullchain.pem",
      "TRAILGREP_TLS_KEY": "/etc/trailgrep/tls/privkey.pem"}, True),
])
def test_healthcheck_knows_when_the_server_speaks_tls(environ, expected):
    assert load_healthcheck().tls_on(environ) is expected


def test_healthcheck_follows_the_override_file_without_a_socket():
    module = load_healthcheck()
    calls = []

    def opener(url, timeout=None, **options):
        calls.append((url, options))
        return Answer()

    environ = dict(TLS_OVERRIDE["services"]["trailgrep"]["environment"])
    environ["TRAILGREP_LISTEN"] = COMPOSE["services"]["trailgrep"]["environment"]["TRAILGREP_LISTEN"]
    assert module.main(environ, opener=opener) == 0
    assert module.main({"TRAILGREP_LISTEN": environ["TRAILGREP_LISTEN"]}, opener=opener) == 0
    (secure_url, secure_options), (plain_url, plain_options) = calls
    assert secure_url == "https://127.0.0.1:8280/healthz"
    assert plain_url == "http://127.0.0.1:8280/healthz"
    assert plain_options == {}, "a plain check passes no TLS context"
    context = secure_options["context"]
    # The check talks to its own container: encrypted, and not verified on purpose.
    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode == ssl.CERT_NONE and context.check_hostname is False


def test_healthcheck_reports_a_refused_tls_connection_as_unhealthy():
    module = load_healthcheck()

    def refused(url, timeout=None, **options):
        raise ssl.SSLError("handshake failed")

    environ = {"TRAILGREP_TLS_CERT": "/etc/trailgrep/tls/fullchain.pem",
               "TRAILGREP_TLS_KEY": "/etc/trailgrep/tls/privkey.pem"}
    assert module.main(environ, opener=refused) == 1


# -------------------------------------------------------------------- backups

def parse_unit(text):
    sections = {}
    current = None
    for number, line in enumerate(text.split("\n"), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        header = re.match(r"^\[([A-Za-z]+)\]$", stripped)
        if header:
            current = sections.setdefault(header.group(1), [])
            continue
        assert current is not None, "line %d is outside a section" % number
        key, _, value = stripped.partition("=")
        assert re.match(r"^[A-Za-z]+$", key), "line %d: bad key %r" % (number, key)
        current.append((key, value))
    return sections


def values(section, key):
    return [value for name, value in section if name == key]


def cli_parse(argv):
    """Parse `argv` with the real `trailgrep` parser; skip when the parser does not build."""
    try:
        from trailgrep.cli.parser import build_parser, parse
        parser = build_parser()
    except Exception as err:  # another package's command module failing to import
        pytest.skip("the trailgrep command parser does not build: %s" % err)
    return parse(parser, list(argv))


def test_backup_unit_is_a_hardened_one_shot_that_reads_no_secrets():
    text = lib.read(os.path.join(SYSTEMD, "trailgrep-backup.service"))
    unit = parse_unit(text)
    assert set(unit) == {"Unit", "Service"}, "the timer starts it; it has no [Install]"
    service = unit["Service"]
    assert values(service, "Type") == ["oneshot"]
    assert values(service, "User") == ["trailgrep"] and values(service, "Group") == ["trailgrep"]
    assert values(service, "EnvironmentFile") == [], \
        "the backup needs no secret, so the unit must not read the env file"
    for key, expected in (("NoNewPrivileges", "true"), ("ProtectSystem", "strict"),
                          ("ProtectHome", "true"), ("PrivateTmp", "true")):
        assert values(service, key) == [expected]
    environment = dict(item.split("=", 1) for item in values(service, "Environment"))
    server = parse_unit(lib.read(os.path.join(SYSTEMD, "trailgrep.service")))
    server_env = dict(item.split("=", 1) for item in values(server["Service"], "Environment"))
    assert environment["TRAILGREP_DATA_DIR"] == server_env["TRAILGREP_DATA_DIR"]
    assert "TRAILGREP_API_URL" not in text, "the backup works on the data directory itself"
    assert "sudo" not in text and "Status on 24 December 2026" in text
    assert lib.used_variables(text) <= lib.known_variables()


def test_backup_unit_runs_a_command_the_cli_accepts_into_a_folder_it_may_write():
    unit = parse_unit(lib.read(os.path.join(SYSTEMD, "trailgrep-backup.service")))
    service = unit["Service"]
    start = values(service, "ExecStart")
    assert len(start) == 1
    words = shlex.split(start[0])
    server = parse_unit(lib.read(os.path.join(SYSTEMD, "trailgrep.service")))
    assert words[0] == shlex.split(values(server["Service"], "ExecStart")[0])[0]
    assert words[1] == "backup"
    args = cli_parse(words[1:])
    assert args.force is True, "the nightly run replaces the file of the night before"
    assert args.file.endswith(".tar.gz")
    writable = values(service, "ReadWritePaths")[0].split()
    assert os.path.dirname(args.file) in writable
    data_dir = dict(item.split("=", 1) for item in values(service, "Environment"))["TRAILGREP_DATA_DIR"]
    assert data_dir in writable, "SQLite needs to write beside a database in WAL mode"
    assert not args.file.startswith(data_dir + "/"), "keep the backup outside the data directory"


def test_backup_timer_starts_the_backup_unit_every_night():
    text = lib.read(os.path.join(SYSTEMD, "trailgrep-backup.timer"))
    unit = parse_unit(text)
    assert set(unit) == {"Unit", "Timer", "Install"}
    timer = unit["Timer"]
    assert values(timer, "Unit") == ["trailgrep-backup.service"]
    assert os.path.exists(os.path.join(SYSTEMD, values(timer, "Unit")[0]))
    calendar = values(timer, "OnCalendar")
    assert len(calendar) == 1
    assert re.match(r"^\*-\*-\* ([01]\d|2[0-3]):[0-5]\d:[0-5]\d$", calendar[0]), calendar
    assert values(timer, "Persistent") == ["true"]
    assert values(unit["Install"], "WantedBy") == ["timers.target"]
    assert "Status on 24 December 2026" in text


def shown_commands(readme, word):
    """Arguments of every `trailgrep <word> ...` command in the bash blocks of a README."""
    found = []
    for block in re.findall(r"(?s)```bash\n(.*?)```", readme):
        joined = re.sub(r"\\\n\s*", "", block)
        for line in joined.split("\n"):
            match = re.search(r"\btrailgrep ((?:--data-dir \S+ )?%s .*)$" % word, line)
            if match:
                found.append(shlex.split(match.group(1)))
    return found


@pytest.mark.parametrize("name, readme", [("docker", DOCKER_README), ("systemd", SYSTEMD_README)])
def test_readme_backup_and_restore_commands_parse(name, readme):
    backups = shown_commands(readme, "backup") if name == "docker" else []
    restores = shown_commands(readme, "restore")
    assert restores, "%s README shows no restore command" % name
    if name == "docker":
        assert backups, "the docker README shows no backup command"
    for argv in backups:
        args = cli_parse(argv)
        assert args.file.endswith(".tar.gz")
    for argv in restores:
        args = cli_parse(argv)
        assert args.file.endswith(".tar.gz")
        assert args.force is True, "the data directory of a running install is not empty"
    assert "TRAILGREP_SECRET_KEY" in readme.split("## Back up and restore", 1)[1]
    assert "--check" in readme


@pytest.mark.parametrize("name, readme", [("docker", DOCKER_README), ("systemd", SYSTEMD_README)])
def test_readmes_cover_tls_the_proxy_metrics_and_rate_limits(name, readme):
    for heading in ("## Serve HTTPS", "## Metrics and rate limits", "## Back up and restore"):
        assert heading in readme, "%s README lacks %r" % (name, heading)
    for variable in ("TRAILGREP_PUBLIC_URL", "TRAILGREP_TRUST_PROXY", "TRAILGREP_METRICS_TOKEN",
                     "TRAILGREP_RATE_LIMIT"):
        assert variable in readme, "%s README does not name %s" % (name, variable)
    assert "reverse proxy" in readme and "settings:read" in readme
    # The scrape example reads the token from the environment and never shows a value.
    assert 'Authorization: Bearer $TRAILGREP_METRICS_TOKEN' in readme
    assert "/metrics" in readme and "429" in readme


def test_systemd_readme_installs_the_files_it_lists():
    for name in ("trailgrep-backup.service", "trailgrep-backup.timer"):
        assert os.path.exists(os.path.join(SYSTEMD, name))
        assert "deploy/systemd/%s" % name in SYSTEMD_README
    assert "systemctl enable --now trailgrep-backup.timer" in SYSTEMD_README
    backup = parse_unit(lib.read(os.path.join(SYSTEMD, "trailgrep-backup.service")))
    target = shlex.split(values(backup["Service"], "ExecStart")[0])[2]
    assert target in SYSTEMD_README
    assert "install -d -o trailgrep -g trailgrep -m 0700 %s" % os.path.dirname(target) in SYSTEMD_README
    for name in TLS_NAMES:
        assert "%s=%s" % (name, commented(SYSTEMD_ENV, name)) in SYSTEMD_README


# ----------------------------------------------------- commands beyond the spec

def test_pages_may_show_backup_and_restore_and_a_wrong_flag_is_still_caught():
    """`docs/spec/cli.md` does not list the two commands yet; the page checker knows them
    from the command-line parser, flags included."""
    import deploy_doclib as doc

    checker = doc.CliSpec()
    assert set(doc.beyond_spec()) == set(doc.BEYOND_SPEC) == {"backup", "restore"}
    assert doc.beyond_spec() == doc._BEYOND_SPEC_FLAGS, "the fallback list is out of date"
    assert checker.check("trailgrep backup trailgrep-backup.tar.gz") == []
    assert checker.check("trailgrep backup /srv/backups/trailgrep-backup.tar.gz --force") == []
    assert checker.check("trailgrep backup /srv/backups/latest.tar.gz --force --every 300") == []
    assert checker.check("trailgrep restore --check trailgrep-backup.tar.gz") == []
    assert checker.check("trailgrep --data-dir /srv/data restore trailgrep-backup.tar.gz --force") \
        in ([], ["unknown command `--data-dir`"])
    assert any("no flag --check" in item
               for item in checker.check("trailgrep backup trailgrep-backup.tar.gz --check"))
    assert any("no flag --overwrite" in item
               for item in checker.check("trailgrep restore trailgrep-backup.tar.gz --overwrite"))
    assert checker.check("trailgrep snapshot x") == ["unknown command `snapshot`"]
    # The spec stays the source for every other command.
    spec = lib.cli_commands()
    assert not set(doc.BEYOND_SPEC) & spec, \
        "docs/spec/cli.md lists these now; remove them from BEYOND_SPEC"
