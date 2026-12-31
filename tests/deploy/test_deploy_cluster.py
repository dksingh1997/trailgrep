"""The files for a deployment on several machines: the Compose file with search and
ingest nodes, and the two systemd units for nodes on plain hosts. Nothing is started;
the commands in them are read by the real command-line parser.
"""

import json
import os
import re
import shlex

import yaml

import deploy_testlib as lib
from test_deploy_helm import parse_unit, values

DOCKER = os.path.join(lib.DEPLOY, "docker")
SYSTEMD = os.path.join(lib.DEPLOY, "systemd")
COMPOSE_TEXT = lib.read(os.path.join(DOCKER, "docker-compose.cluster.yml"))
COMPOSE = yaml.safe_load(COMPOSE_TEXT)
COMPOSE_ENV = lib.read(os.path.join(DOCKER, "cluster.env.example"))
NODE_ENV = lib.read(os.path.join(SYSTEMD, "node.env.example"))
_REFERENCE = re.compile(r"\$\{([A-Z][A-Z0-9_]*)(?::[-?]([^}]*))?\}")


def run_of(argv):
    """The parsed arguments of a `trailgrep` command line."""
    from trailgrep.cli.parser import build_parser, parse
    args = parse(build_parser(), list(argv))
    assert callable(getattr(args, "run", None)), argv
    return args


def filled(text, settings=None):
    """`${NAME:-default}` and `${NAME}` replaced by the setting or the default."""
    settings = settings or {}

    def swap(match):
        name, default = match.group(1), match.group(2)
        assert name in settings or default is not None, "%s has no value" % name
        return settings.get(name, default)

    return _REFERENCE.sub(swap, str(text))


def plain_settings(text):
    """An env file as a dict, with the lines that are off (`# NAME=value`) as well."""
    on, offered = {}, set()
    for line in text.split("\n"):
        match = re.match(r"^(# )?([A-Z][A-Z0-9_]*)=(\S*)$", line)
        if match:
            offered.add(match.group(2))
            if not match.group(1):
                on[match.group(2)] = match.group(3)
        else:
            assert not line or line.startswith("#"), "not NAME=value: %r" % line
    return on, offered


# --------------------------------------------------------------------------- Compose


def test_the_image_and_the_units_share_four_heaps_among_their_threads():
    """The C library's heap for each thread keeps what the thread freed; the processes
    are started with four heaps, and the pages that say so name the same number."""
    dockerfile = lib.read(os.path.join(DOCKER, "Dockerfile"))
    block = re.search(r"(?m)^ENV (?:.*\\\n)*.*$", dockerfile).group(0)
    assert re.search(r"(?m)^\s+MALLOC_ARENA_MAX=4 \\$", block), block
    for name in ("trailgrep.service", "trailgrep-search-node.service",
                 "trailgrep-ingest-node.service"):
        unit = lib.read(os.path.join(SYSTEMD, name))
        assert "\nEnvironment=MALLOC_ARENA_MAX=4\n" in unit, name
        # The file of settings is read first in the unit, and what it says wins.
        assert unit.index("EnvironmentFile=") < unit.index("Environment=MALLOC_ARENA_MAX")
    settings = json.loads(lib.read(os.path.join(lib.ROOT, "docs", "architecture",
                                                "cluster-settings.json")))
    assert settings["server"]["process"]["MALLOC_ARENA_MAX"]["value"] == 4
    page = lib.read(os.path.join(lib.ROOT, "docs", "site", "operations", "several-machines.md"))
    assert "`MALLOC_ARENA_MAX=4`" in page


def test_the_cluster_file_has_one_server_readers_and_writers():
    services = COMPOSE["services"]
    assert set(services) == {"trailgrep", "search", "ingest"}
    for name, service in services.items():
        environment = service["environment"]
        assert environment["TRAILGREP_ENGINE"] == "chunk", name
        assert environment["TRAILGREP_ENGINE_URL"] == \
            services["trailgrep"]["environment"]["TRAILGREP_ENGINE_URL"], \
            "%s reads another index than the server" % name
        assert service["image"] == "trailgrep:local" and service["restart"] == "unless-stopped"
        mounted = [volume.split(":")[1] for volume in service["volumes"]]
        assert "/srv/trailgrep-index" in mounted, "%s does not see the shared index" % name
    assert filled(services["trailgrep"]["environment"]["TRAILGREP_ENGINE_URL"]) == \
        "/srv/trailgrep-index"
    assert "mkdir -p /var/lib/trailgrep /srv/trailgrep-index" in \
        lib.read(os.path.join(DOCKER, "Dockerfile")), \
        "the image has to own the folder the index volume is mounted at"
    assert services["trailgrep"]["command"] == ["serve"]
    assert "deploy" not in services["trailgrep"], "the server stays single"
    assert set(COMPOSE["volumes"]) == {"trailgrep-data", "index-data"}


def test_the_server_finds_the_search_nodes_by_the_name_of_their_service():
    from trailgrep.cluster.remotefan import parse_nodes
    from trailgrep.cluster.searchnode import DEFAULT_PORT

    services = COMPOSE["services"]
    search = run_of(services["search"]["command"])
    assert search.listen == "0.0.0.0:%d" % DEFAULT_PORT
    nodes = parse_nodes(services["trailgrep"]["environment"]["TRAILGREP_CHUNK_SEARCH_NODES"])
    assert nodes == ["http://search:%d" % DEFAULT_PORT]
    assert services["search"]["expose"] == [str(DEFAULT_PORT)]
    assert "ports" not in services["search"], "a search node is not published on the host"
    # The health check of the image asks the address in TRAILGREP_LISTEN.
    assert services["search"]["environment"]["TRAILGREP_LISTEN"] == search.listen
    for name in ("trailgrep", "search"):
        assert services[name]["environment"]["TRAILGREP_CLUSTER_KEY"].startswith(
            "${TRAILGREP_CLUSTER_KEY:?"), "%s must not start without the cluster key" % name
    assert "TRAILGREP_CLUSTER_KEY" not in services["ingest"]["environment"], \
        "an ingest node talks to the bucket only"
    assert filled(services["search"]["deploy"]["replicas"]) == "2"


def test_the_ingest_service_runs_a_command_that_parses():
    service = COMPOSE["services"]["ingest"]
    assert service["profiles"] == ["ingest"]
    probe = service["healthcheck"]["test"]
    assert probe == ["CMD", "python", "/opt/trailgrep/healthcheck.py", "writer"]
    assert service["environment"]["TRAILGREP_NODE_METRICS_LISTEN"] == "0.0.0.0:8292"
    assert service["environment"]["TRAILGREP_METRICS_TOKEN"] is None
    assert service["expose"] == ["8292"] and "ports" not in service
    from trailgrep.cluster.ingestnode import STOP_SECONDS
    assert int(service["stop_grace_period"].rstrip("s")) > STOP_SECONDS
    args = run_of([filled(word) for word in service["command"]])
    assert (args.path, args.source, args.index) == ("/srv/logs", "aws:cloudtrail", "cloudtrail")
    assert args.workers == 2 and args.lease_seconds == 60 and args.watch is True
    assert any(volume.endswith(":/srv/logs:ro") for volume in service["volumes"])


def test_the_example_env_file_offers_what_the_cluster_file_reads():
    on, offered = plain_settings(COMPOSE_ENV)
    assert on == {"TRAILGREP_SECRET_KEY": "", "TRAILGREP_ADMIN_API_KEY": "",
                  "TRAILGREP_CLUSTER_KEY": ""}
    read = set(match.group(1) for match in _REFERENCE.finditer(COMPOSE_TEXT))
    passed = set(name for service in COMPOSE["services"].values()
                 for name, value in service["environment"].items() if value is None)
    # The TLS overlay is used with the same `.env`: what it reads is offered there too.
    overlay = set(match.group(1) for match in _REFERENCE.finditer(
        lib.read(os.path.join(DOCKER, "docker-compose.cluster-tls.yml"))))
    assert overlay == {"CLUSTER_TLS_DIR", "TLS_READERS"} and not overlay & (read | passed)
    assert read | passed | overlay == offered, sorted((read | passed | overlay) ^ offered)
    from trailgrep.cluster.remotefan import parse_nodes
    example = re.search(r"(?m)^# TLS_READERS=(\S+)$", COMPOSE_ENV).group(1)
    assert len(parse_nodes(example)) == 2 and all(
        node.startswith("https://") and node.endswith(":8291") for node in parse_nodes(example))
    assert lib.used_variables(COMPOSE_TEXT) | lib.used_variables(COMPOSE_ENV) <= \
        lib.known_variables()
    # What was run is said with its date, and so is what was not.
    assert "Status on 26 December 2026: run on one laptop" in COMPOSE_TEXT
    assert "Not run: with a bucket" in COMPOSE_TEXT


# --------------------------------------------------------------------------- systemd


def test_the_node_units_run_commands_that_parse_with_the_example_settings():
    on, _ = plain_settings(NODE_ENV)
    assert on["TRAILGREP_CLUSTER_KEY"] == "", "the example holds no key"
    assert on["TRAILGREP_ENGINE_URL"].startswith("s3://example-")
    commands = {}
    for name in ("trailgrep-search-node.service", "trailgrep-ingest-node.service"):
        unit = parse_unit(lib.read(os.path.join(SYSTEMD, name)))
        start = values(unit["Service"], "ExecStart")[0]
        words = shlex.split(filled(start, on))
        assert words[0] == "/opt/trailgrep/venv/bin/trailgrep"
        commands[name] = run_of(words[1:])
        environment = dict(item.split("=", 1) for item in values(unit["Service"], "Environment"))
        assert environment["TRAILGREP_ENGINE"] == "chunk"
        assert environment["TRAILGREP_CHUNK_CACHE_DIR"].startswith("/var/lib/trailgrep/")
        assert values(unit["Service"], "EnvironmentFile") == ["/etc/trailgrep/node.env"]
        assert not values(unit["Unit"], "Requires"), "a node needs no other service"
    search = commands["trailgrep-search-node.service"]
    assert search.listen == on["NODE_LISTEN"] and search.workers == int(on["NODE_WORKERS"])
    ingest = commands["trailgrep-ingest-node.service"]
    assert (ingest.path, ingest.source, ingest.index) == \
        (on["INGEST_PATH"], on["INGEST_SOURCE_TYPE"], on["INGEST_INDEX"])
    assert ingest.workers == int(on["INGEST_WORKERS"]) and ingest.watch is True
    assert ingest.lease_seconds == float(on["INGEST_LEASE_SECONDS"])
    assert lib.used_variables(NODE_ENV) <= lib.known_variables()


def test_an_ingest_node_is_given_the_time_to_write_down_where_it_stopped():
    from trailgrep.cluster.ingestnode import STOP_SECONDS

    unit = parse_unit(lib.read(os.path.join(SYSTEMD, "trailgrep-ingest-node.service")))
    assert values(unit["Service"], "KillSignal") == ["SIGTERM"]
    assert float(values(unit["Service"], "TimeoutStopSec")[0]) > STOP_SECONDS


def test_cluster_tls_overlay_protects_private_ports_and_keeps_keys_separate():
    from trailgrep.cluster import transport

    overlay = yaml.safe_load(lib.read(os.path.join(DOCKER, "docker-compose.cluster-tls.yml")))
    for role, service in overlay["services"].items():
        assert filled(COMPOSE["services"][role]["mem_limit"]) == "4g"
        env = service["environment"]
        assert env[transport.REQUIRE] == "1"
        assert all(mount.endswith(":ro") for mount in service["volumes"])
        paths = {mount.rsplit(":", 2)[1] for mount in service["volumes"]}
        if role == "trailgrep":
            assert paths == {env["SSL_CERT_FILE"]}
            assert filled(env["TRAILGREP_CHUNK_SEARCH_NODES"]) == "https://search:8291"
        else:
            assert paths == {env[transport.CERT], env[transport.KEY]}
    assert set(overlay["services"]) == {"search", "ingest", "trailgrep"}


def test_writer_and_reader_health_checks_follow_actual_node_tls(tmp_path, monkeypatch):
    import importlib.util
    import shutil
    import socket
    import subprocess

    import pytest

    from trailgrep.cluster import telemetry, transport

    if not shutil.which("openssl"):
        pytest.skip("requires openssl to issue a temporary certificate")
    spec = importlib.util.spec_from_file_location("node_health", os.path.join(DOCKER, "healthcheck.py"))
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)
    cert, key = tmp_path / "chain.crt", tmp_path / "private.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True, timeout=30)
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", 0))
        except PermissionError:
            pytest.skip("loopback sockets disabled")
        port = sock.getsockname()[1]
    env = {transport.CERT: str(cert), transport.KEY: str(key), transport.REQUIRE: "1"}
    listen = "127.0.0.1:%d" % port
    for name, value in {**env, telemetry.LISTEN: listen}.items():
        monkeypatch.setenv(name, value)
    # Even a busy, unready worker is still alive. Both roles should pass this check.
    monitor = telemetry.NodeMetrics("writer", dict, lambda: False)
    with monitor.serve() as server:
        assert server.scheme == "https"
        assert monitor.response("/readyz")[0] == 503
        for variable in (telemetry.LISTEN, "TRAILGREP_LISTEN"):
            role = "writer" if variable == telemetry.LISTEN else "reader"
            assert check.main({**env, variable: "0.0.0.0:%d" % port}, role=role) == 0
