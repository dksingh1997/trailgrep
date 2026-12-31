"""The Compose stack, its env file, the Dockerfile and the health check agree with the specs."""

import importlib.util
import json
import os
import re
import subprocess
import sys

import pytest
import yaml

import deploy_testlib as lib

DOCKER = os.path.join(lib.DEPLOY, "docker")
COMPOSE = yaml.safe_load(lib.read(os.path.join(DOCKER, "docker-compose.yml")))
COMPOSE_TEXT = lib.read(os.path.join(DOCKER, "docker-compose.yml"))
# The optional override that turns on the server's own TLS; it reads `.env` as well.
TLS_TEXT = lib.read(os.path.join(DOCKER, "docker-compose.tls.yml"))
TLS_OVERRIDE = yaml.safe_load(TLS_TEXT)
ENV_EXAMPLE = lib.read(os.path.join(DOCKER, "env.example"))
DOCKERFILE = lib.read(os.path.join(DOCKER, "Dockerfile"))
SERVICES = COMPOSE["services"]

_INTERPOLATION = re.compile(r"(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)")


def env_example_names():
    """Variable names in env.example, whether the line is on or commented out."""
    return set(re.findall(r"(?m)^#?\s?([A-Z][A-Z0-9_]*)=", ENV_EXAMPLE))


def compose_variables():
    """Names Compose takes from `.env`: `${NAME...}` and pass-through keys with no value."""
    names = set(_INTERPOLATION.findall(COMPOSE_TEXT)) | set(_INTERPOLATION.findall(TLS_TEXT))
    for service in list(SERVICES.values()) + list(TLS_OVERRIDE["services"].values()):
        for key, value in (service.get("environment") or {}).items():
            if value is None:
                names.add(key)
    return names


def container_port(mapping):
    return int(str(mapping).rsplit(":", 1)[1])


def host_address(mapping):
    parts = str(mapping).split(":")
    return ":".join(parts[:-2]) if len(parts) > 2 else ""


def test_services_and_profiles():
    assert set(SERVICES) == {"quickwit", "trailgrep", "minio"}
    assert SERVICES["minio"].get("profiles") == ["minio"]
    assert "profiles" not in SERVICES["quickwit"] and "profiles" not in SERVICES["trailgrep"]


def test_quickwit_image_is_the_official_one_and_pinned():
    assert SERVICES["quickwit"]["image"] == "quickwit/quickwit:0.9.3"
    assert SERVICES["quickwit"]["command"] == ["run"]


def test_no_image_uses_latest_or_no_tag():
    for name, service in SERVICES.items():
        image = service["image"]
        default = re.sub(r"^\$\{[A-Z][A-Z0-9_]*:-(.*)\}$", r"\1", image)
        assert ":" in default and not default.endswith(":latest"), \
            "%s: image %r is not pinned to a tag" % (name, image)


def test_trailgrep_runs_the_documented_server_command():
    service = SERVICES["trailgrep"]
    assert service["command"] == ["serve"]
    assert "serve" in lib.cli_commands()
    assert re.search(r'(?m)^ENTRYPOINT \["trailgrep"\]$', DOCKERFILE)
    build = service["build"]
    dockerfile = os.path.normpath(os.path.join(DOCKER, build["context"], build["dockerfile"]))
    assert dockerfile == os.path.join(DOCKER, "Dockerfile")
    assert os.path.normpath(os.path.join(DOCKER, build["context"])) == lib.ROOT


def test_ports_match_the_spec_defaults():
    api_port = lib.spec_default_port("LISTEN")
    engine_port = lib.spec_default_port("ENGINE_URL")
    trailgrep = SERVICES["trailgrep"]
    quickwit = SERVICES["quickwit"]
    assert [container_port(p) for p in trailgrep["ports"]] == [api_port]
    assert [container_port(p) for p in quickwit["ports"]] == [engine_port]
    env = trailgrep["environment"]
    assert env["TRAILGREP_LISTEN"] == "0.0.0.0:%d" % api_port
    assert env["TRAILGREP_ENGINE_URL"] == "http://quickwit:%d" % engine_port
    assert re.search(r"(?m)^EXPOSE %d$" % api_port, DOCKERFILE)


def test_the_engine_is_never_published_beyond_loopback():
    # Quickwit has no authentication (research/quickwit-cheatsheet.md, section 1.5).
    for mapping in SERVICES["quickwit"]["ports"] + SERVICES["minio"]["ports"]:
        assert host_address(mapping) == "127.0.0.1", mapping
    for mapping in SERVICES["trailgrep"]["ports"]:
        assert host_address(mapping) == "${BIND_ADDRESS:-127.0.0.1}", mapping


def test_named_volumes_hold_the_data():
    declared = set(COMPOSE["volumes"])
    assert {"trailgrep-data", "quickwit-data"} <= declared
    used = set()
    for service in SERVICES.values():
        for volume in service.get("volumes", []):
            source = str(volume).split(":", 1)[0]
            if not source.startswith((".", "/")):
                used.add(source)
    assert used == declared, "declared and mounted named volumes differ"
    trailgrep = SERVICES["trailgrep"]
    data_dir = trailgrep["environment"]["TRAILGREP_DATA_DIR"]
    assert "trailgrep-data:%s" % data_dir in trailgrep["volumes"]
    assert re.search(r"TRAILGREP_DATA_DIR=%s\b" % re.escape(data_dir), DOCKERFILE)
    assert "quickwit-data:/quickwit/qwdata" in SERVICES["quickwit"]["volumes"]


def test_object_store_default_is_inside_the_data_volume():
    env = SERVICES["trailgrep"]["environment"]
    default = re.match(r"^\$\{TRAILGREP_OBJSTORE_URL:-(.*)\}$", env["TRAILGREP_OBJSTORE_URL"]).group(1)
    assert default.startswith("file://" + env["TRAILGREP_DATA_DIR"] + "/")


def test_trailgrep_variables_are_defined_by_the_specs():
    # The specs' variables, plus the settings the server itself defines (TLS, the public
    # URL, rate limits, the metrics token): `trailgrep.server.config.SETTINGS`.
    known = lib.known_variables()
    used = set()
    for service in SERVICES.values():
        used |= set(k for k in (service.get("environment") or {}) if k.startswith("TRAILGREP_"))
    used |= lib.used_variables(COMPOSE_TEXT) | lib.used_variables(ENV_EXAMPLE)
    used |= lib.used_variables(DOCKERFILE) | lib.used_variables(TLS_TEXT)
    assert used - known == set(), "not a spec variable or a server setting: %s" % sorted(
        used - known)
    assert lib.used_variables(DOCKERFILE) <= lib.spec_variables()
    # Every server setting in api.md section 6 is set or offered by the stack.
    server = {"TRAILGREP_DATA_DIR", "TRAILGREP_ENGINE_URL", "TRAILGREP_LISTEN", "TRAILGREP_SECRET_KEY",
              "TRAILGREP_ADMIN_API_KEY", "TRAILGREP_OBJSTORE_URL"}
    assert server <= set(SERVICES["trailgrep"]["environment"])


def test_env_example_documents_every_variable_and_nothing_else():
    assert compose_variables() == env_example_names()


def test_env_example_explains_each_variable():
    lines = ENV_EXAMPLE.split("\n")
    for index, line in enumerate(lines):
        if re.match(r"^#?\s?[A-Z][A-Z0-9_]*=", line):
            # Walk up over other settings in the same group to the nearest prose comment.
            above = index - 1
            while above >= 0 and re.match(r"^#?\s?[A-Z][A-Z0-9_]*=", lines[above]):
                above -= 1
            assert above >= 0 and lines[above].startswith("# "), \
                "env.example line %d (%s) has no comment above it" % (index + 1, line)


def test_secrets_have_no_default_values():
    for name in ("TRAILGREP_SECRET_KEY", "TRAILGREP_ADMIN_API_KEY"):
        assert re.search(r"(?m)^%s=$" % name, ENV_EXAMPLE), "%s must be empty" % name
        value = SERVICES["trailgrep"]["environment"][name]
        assert value.startswith("${%s:?" % name), "%s must be required, not defaulted" % name
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        assert re.search(r"(?m)^# %s=$" % name, ENV_EXAMPLE)


def test_startup_order():
    depends = SERVICES["trailgrep"]["depends_on"]
    assert depends["quickwit"]["condition"] == "service_healthy"
    assert "healthcheck" in SERVICES["quickwit"]
    # A service without a profile may only depend on a profiled one optionally.
    for name in ("trailgrep", "quickwit"):
        assert SERVICES[name]["depends_on"]["minio"]["required"] is False


def test_quickwit_config_is_mounted_and_uses_documented_keys():
    mounts = SERVICES["quickwit"]["volumes"]
    assert "./quickwit.yaml:/quickwit/config/quickwit.yaml:ro" in mounts
    config = yaml.safe_load(lib.read(os.path.join(DOCKER, "quickwit.yaml")))
    allowed = {"version", "cluster_id", "listen_address", "data_dir", "metastore_uri",
               "default_index_root_uri", "storage", "indexer"}
    assert set(config) <= allowed
    assert str(config["version"]) in ("0.7", "0.8")
    assert config["data_dir"] == "/quickwit/qwdata"
    for name in re.findall(r"\$\{([A-Z][A-Z0-9_]*)", lib.read(os.path.join(DOCKER, "quickwit.yaml"))):
        assert name in SERVICES["quickwit"]["environment"], \
            "quickwit.yaml reads %s but Compose does not pass it" % name


# ------------------------------------------------------------------ Dockerfile


def test_dockerfile_base_user_and_health_check():
    froms = re.findall(r"(?m)^FROM (\S+)", DOCKERFILE)
    # The stage that builds the native chunk reader, then the build and the runtime stage.
    # All three are the same Debian release: the library is linked against its C library.
    assert froms == ["rust:${RUST_VERSION}-slim-bookworm",
                     "python:${PYTHON_VERSION}-slim-bookworm",
                     "python:${PYTHON_VERSION}-slim-bookworm"]
    assert re.search(r"(?m)^ARG PYTHON_VERSION=3\.\d+$", DOCKERFILE)
    assert re.search(r"(?m)^ARG RUST_VERSION=1(\.\d+)?$", DOCKERFILE)
    user = re.findall(r"(?m)^USER (\S+)", DOCKERFILE)
    assert user and user[-1] not in ("root", "0", "0:0"), "the image must not run as root"
    assert re.match(r"^\d+:\d+$", user[-1]), "a numeric USER lets Kubernetes check runAsNonRoot"
    assert "HEALTHCHECK" in DOCKERFILE and "healthcheck.py" in DOCKERFILE
    assert "/healthz" in lib.api_paths()
    assert "curl" not in re.sub(r"(?m)^\s*#.*$", "", DOCKERFILE), "the slim image has no curl"
    assert "pip install --no-cache-dir" in DOCKERFILE


def test_dockerignore_keeps_the_context_small():
    ignore = lib.read(os.path.join(DOCKER, "Dockerfile.dockerignore")).split("\n")
    rules = [line for line in ignore if line and not line.startswith("#")]
    assert rules[0] == "*"
    copied = re.findall(r"(?m)^COPY (?!--from)(.+) \S+$", DOCKERFILE)
    sources = [item for group in copied for item in group.split()]
    assert sources
    for source in sources:
        # Kept by name, or inside a folder that is kept (native/ for the native reader).
        kept = ["!" + source] + ["!" + source[:at] for at, sign in enumerate(source)
                                 if sign == "/"]
        assert set(kept) & set(rules), "%s is copied but excluded from the context" % source
        assert os.path.exists(os.path.join(lib.ROOT, source))
    # What a build of the native reader on this machine left is no part of the context.
    assert rules.index("!native") < rules.index("native/target"), "a later rule wins"


def load_healthcheck():
    spec = importlib.util.spec_from_file_location(
        "trailgrep_deploy_healthcheck", os.path.join(DOCKER, "healthcheck.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeResponse(object):
    def __init__(self, status):
        self.status = status
        self.closed = False

    def close(self):
        self.closed = True


@pytest.mark.parametrize("listen, url", [
    (None, "http://127.0.0.1:8280/healthz"),
    ("0.0.0.0:8280", "http://127.0.0.1:8280/healthz"),
    ("127.0.0.1:9000", "http://127.0.0.1:9000/healthz"),
    (":8280", "http://127.0.0.1:8280/healthz"),
    ("[::]:8280", "http://127.0.0.1:8280/healthz"),
    ("::1:8280", "http://[::1]:8280/healthz"),
    ("trailgrep.example.com:443", "http://trailgrep.example.com:443/healthz"),
])
def test_healthcheck_url(listen, url):
    assert load_healthcheck().health_url(listen) == url
    assert load_healthcheck().health_url(listen, tls=True) == "https" + url[len("http"):]


def test_healthcheck_rejects_a_bad_listen_address():
    module = load_healthcheck()
    with pytest.raises(ValueError):
        module.health_url("no-port")
    assert module.main({"TRAILGREP_LISTEN": "no-port"}, opener=lambda *a, **k: FakeResponse(200)) == 1


def test_healthcheck_exit_codes_without_a_socket():
    module = load_healthcheck()
    seen = []

    def healthy(url, timeout=None):
        seen.append(url)
        return FakeResponse(200)

    def unhealthy(url, timeout=None):
        return FakeResponse(503)

    def refused(url, timeout=None):
        raise OSError("connection refused")

    assert module.main({"TRAILGREP_LISTEN": "0.0.0.0:8280"}, opener=healthy) == 0
    assert seen == ["http://127.0.0.1:%d/healthz" % lib.spec_default_port("LISTEN")]
    assert module.main({}, opener=unhealthy) == 1
    assert module.main({}, opener=refused) == 1


NODE_PAIR = {"TRAILGREP_CLUSTER_TLS_CERT": "/etc/trailgrep/node/tls.crt",
             "TRAILGREP_CLUSTER_TLS_KEY": "/etc/trailgrep/node/tls.key"}


def https_only(seen):
    """A listener that speaks TLS: a plain request never gets an answer."""
    def opener(url, timeout=None, **options):
        seen.append(url)
        if not url.startswith("https://") or "context" not in options:
            raise OSError("plain HTTP sent to a TLS listener")
        return FakeResponse(200)
    return opener


@pytest.mark.parametrize("command, role", [
    (b"trailgrep\0node\0search\0--listen\x000.0.0.0:8291\0", "reader"),
    (b"/sbin/docker-init\0--\0trailgrep\0node\0search\0", "reader"),
    (b"python\0-m\0trailgrep\0node\0ingest\0s3://logs/raw\0", "writer"),
    (b"/bin/sh\0-c\0exec trailgrep node search --workers 4\0", "reader"),
    (b"trailgrep\0serve\0", None),
    (b"trailgrep\0node\0status\0s3://logs/raw\0", None),
    (b"node\0", None),
    (b"", None),
    (None, None),
])
def test_healthcheck_reads_the_role_from_the_command_of_the_container(command, role):
    assert load_healthcheck().role_of(command) == role


def test_healthcheck_without_a_role_probes_a_tls_reader_over_https():
    """The image's own HEALTHCHECK passes no role. A search node started from the
    image with the node certificate pair listens with TLS: asked over plain HTTP it
    never answers, and an orchestrator would restart a healthy node in a loop."""
    module = load_healthcheck()
    environ = dict(NODE_PAIR, TRAILGREP_LISTEN="0.0.0.0:8291")
    seen = []
    command = b"trailgrep\0node\0search\0--listen\x000.0.0.0:8291\0"
    assert module.main(dict(environ), opener=https_only(seen), command=command) == 0
    assert seen == ["https://127.0.0.1:8291/healthz"]
    # The same check as the shipped Compose file spells it.
    assert module.main(dict(environ), opener=https_only(seen), role="reader") == 0
    # The API server of that environment has no certificate pair of its own.
    del seen[:]
    assert module.main(dict(environ), opener=https_only(seen), command=b"trailgrep\0serve\0") == 1
    assert seen == ["http://127.0.0.1:8291/healthz"]


def test_healthcheck_of_the_image_reads_the_first_process(tmp_path, monkeypatch):
    """With no argument and the process's own environment: `/proc/1/cmdline`."""
    module = load_healthcheck()
    line = tmp_path / "cmdline"
    line.write_bytes(b"trailgrep\0node\0search\0--listen\x000.0.0.0:8291\0")
    monkeypatch.setattr(module, "COMMAND", str(line))
    for name in ("TRAILGREP_TLS_CERT", "TRAILGREP_TLS_KEY", "TRAILGREP_NODE_METRICS_LISTEN"):
        monkeypatch.delenv(name, raising=False)
    for name, value in dict(NODE_PAIR, TRAILGREP_LISTEN="0.0.0.0:8291").items():
        monkeypatch.setenv(name, value)
    seen = []
    assert module.main(opener=https_only(seen)) == 0
    assert seen == ["https://127.0.0.1:8291/healthz"]
    # Where the command cannot be read the check is what it was: the API server,
    # or a writer when it has a metrics listener.
    monkeypatch.setattr(module, "COMMAND", str(tmp_path / "absent"))
    assert module.command_line() is None
    del seen[:]
    assert module.main(opener=https_only(seen)) == 1
    assert seen == ["http://127.0.0.1:8291/healthz"]


def test_healthcheck_role_argument_wins_and_a_writer_needs_its_listener():
    module = load_healthcheck()
    seen = []

    def healthy(url, timeout=None, **options):
        seen.append(url)
        return FakeResponse(200)

    reader = b"trailgrep\0node\0search\0"
    writer = b"trailgrep\0node\0ingest\0s3://logs/raw\0"
    environ = {"TRAILGREP_LISTEN": "0.0.0.0:8280", "TRAILGREP_NODE_METRICS_LISTEN": "0.0.0.0:8292"}
    assert module.main(dict(environ), opener=healthy, role="planner", command=reader) == 0
    assert module.main(dict(environ), opener=healthy, command=writer) == 0
    assert module.main(dict(environ), opener=healthy, command=reader) == 0
    # The search node is on its own default: it does not read TRAILGREP_LISTEN, which
    # the image sets to the address of the API server.
    assert seen == ["http://127.0.0.1:8280/healthz", "http://127.0.0.1:8292/healthz",
                    "http://127.0.0.1:8291/healthz"]
    # An ingest node listens nowhere unless it serves its metrics.
    del seen[:]
    assert module.main({"TRAILGREP_LISTEN": "0.0.0.0:8280"}, opener=healthy, command=writer) == 1
    assert seen == []
    assert module.main(dict(environ), opener=healthy, role="scheduler") == 1
    assert seen == []


def test_the_image_healthcheck_passes_no_role():
    """So it has to find the role itself (see the tests above)."""
    check, = [words for name, words in dockerfile_instructions() if name == "HEALTHCHECK"]
    assert check.endswith('CMD ["python", "/opt/trailgrep/healthcheck.py"]')


def dockerfile_instructions():
    """`(instruction, arguments)` pairs, with backslash continuations joined."""
    found = []
    current = ""
    for line in DOCKERFILE.split("\n"):
        if not current and (not line.strip() or line.lstrip().startswith("#")):
            continue
        current += line
        if current.rstrip().endswith("\\"):
            current = current.rstrip()[:-1] + " "  # Docker joins the lines
            continue
        word, _, rest = current.strip().partition(" ")
        found.append((word, rest))
        current = ""
    return found


def test_dockerfile_uses_known_instructions_and_valid_shell(tmp_path):
    instructions = dockerfile_instructions()
    known = {"ARG", "FROM", "WORKDIR", "COPY", "RUN", "LABEL", "ENV", "USER", "VOLUME", "EXPOSE",
             "HEALTHCHECK", "ENTRYPOINT", "CMD"}
    assert set(word for word, _ in instructions) <= known
    runs = [rest for word, rest in instructions if word == "RUN"]
    assert len(runs) == 3, "the native reader, the package, the user and its folders"
    assert runs[0] == "cargo build --release --locked"
    for number, script in enumerate(runs):
        path = tmp_path / ("run-%d.sh" % number)
        path.write_text(script + "\n", encoding="utf-8")
        result = subprocess.run(["sh", "-n", str(path)], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True)
        assert result.returncode == 0, result.stderr
    # ENTRYPOINT and CMD are in exec form, so signals reach the server process.
    for word in ("ENTRYPOINT", "CMD"):
        value = [rest for name, rest in instructions if name == word][-1]
        assert json.loads(value), word
    assert json.loads([rest for name, rest in instructions if name == "CMD"][-1]) == ["serve"]


def test_image_installs_no_optional_dependency_group_by_default():
    """The S3 object store uses the project's own client, so the image needs no extra."""
    assert re.search(r'(?m)^ARG EXTRAS=""$', DOCKERFILE)
    assert 'pip install --no-cache-dir --editable ".[${EXTRAS}]"' in DOCKERFILE
    assert "pip install --no-cache-dir --editable .;" in DOCKERFILE
    objstore = lib.read(os.path.join(lib.ROOT, "src", "trailgrep", "objstore", "__init__.py"))
    assert "No third-party package" in objstore and "import boto3" not in objstore
    assert "AWS_ENDPOINT_URL" not in COMPOSE_TEXT and "AWS_ENDPOINT_URL" not in ENV_EXAMPLE
    # The endpoint of an S3-compatible store travels in the store URL (objstore.open_store).
    assert "TRAILGREP_OBJSTORE_URL=s3://trailgrep/collect?endpoint=http://minio:9000" in ENV_EXAMPLE
    sys.path.insert(0, os.path.join(lib.ROOT, "src"))
    try:
        from trailgrep.objstore import open_store
        store = open_store("s3://trailgrep/collect?endpoint=http://minio:9000")
    finally:
        sys.path.pop(0)
    assert (store.bucket, store.prefix, store.endpoint) == ("trailgrep", "collect/", "http://minio:9000")


@pytest.mark.parametrize("role", ["planner", "reader", "writer"])
def test_health_scheme_depends_only_on_the_listeners_own_pair(role):
    module = load_healthcheck()
    node = {"TRAILGREP_CLUSTER_TLS_CERT": "node.crt", "TRAILGREP_CLUSTER_TLS_KEY": "node.key"}
    api = {"TRAILGREP_TLS_CERT": "api.crt", "TRAILGREP_TLS_KEY": "api.key"}
    assert module.tls_on(node, role) == (role != "planner")
    assert module.tls_on(api, role) == (role == "planner")
    assert module.tls_on({**node, **api}, role)
    assert not module.tls_on({}, role)
