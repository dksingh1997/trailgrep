"""The Helm chart and the systemd units, checked without Helm or systemd.

Helm templates are Go templates, so they are not parsed as YAML here. The tests check
the chart metadata, that every value a template reads exists in values.yaml, that template
actions are balanced, and that the objects the brief lists are present.
"""

import os
import re

import pytest
import yaml

import deploy_testlib as lib

CHART = os.path.join(lib.DEPLOY, "helm", "trailgrep")
TEMPLATES = lib.walk(os.path.join(CHART, "templates"))
TEMPLATE_TEXT = {os.path.basename(path): lib.read(path) for path in TEMPLATES}
ALL_TEMPLATES = "\n".join(TEMPLATE_TEXT.values())
VALUES = yaml.safe_load(lib.read(os.path.join(CHART, "values.yaml")))
CHART_META = yaml.safe_load(lib.read(os.path.join(CHART, "Chart.yaml")))

SYSTEMD = os.path.join(lib.DEPLOY, "systemd")
UNITS = ("trailgrep.service", "trailgrep-quickwit.service",
         "trailgrep-search-node.service", "trailgrep-ingest-node.service")


def value_paths(node, prefix=()):
    """Every dotted path that exists in values.yaml, including intermediate maps."""
    paths = set()
    if isinstance(node, dict):
        for key, value in node.items():
            paths.add(prefix + (key,))
            paths |= value_paths(value, prefix + (key,))
    return paths


def actions(text):
    return re.findall(r"\{\{-?\s*(.*?)\s*-?\}\}", text, flags=re.S)


# ---------------------------------------------------------------------- chart

def test_chart_metadata():
    assert CHART_META["apiVersion"] == "v2"
    assert CHART_META["name"] == "trailgrep" == os.path.basename(CHART)
    assert CHART_META["type"] == "application"
    assert re.match(r"^\d+\.\d+\.\d+$", CHART_META["version"])
    assert isinstance(CHART_META["appVersion"], str), "appVersion must be quoted"
    assert len(CHART_META["description"]) > 30


def test_chart_has_the_objects_the_brief_lists():
    kinds = set(re.findall(r"(?m)^kind: (\w+)$", ALL_TEMPLATES))
    assert {"Deployment", "Service", "ConfigMap", "ServiceAccount"} <= kinds
    assert "Secret" not in kinds, "the chart references a Secret, it never creates one"
    assert "eks.amazonaws.com/role-arn" in TEMPLATE_TEXT["serviceaccount.yaml"]
    assert ".Values.serviceAccount.roleArn" in TEMPLATE_TEXT["serviceaccount.yaml"]
    deployment = TEMPLATE_TEXT["deployment.yaml"]
    assert deployment.count("secretKeyRef:") >= 2
    assert ".Values.existingSecret" in deployment
    assert "configMapRef:" in deployment
    assert 'serviceAccountName: {{ include "trailgrep.serviceAccountName" . }}' in deployment


@pytest.mark.parametrize("name", sorted(TEMPLATE_TEXT))
def test_template_actions_are_balanced(name):
    text = TEMPLATE_TEXT[name]
    assert text.count("{{") == text.count("}}"), "unbalanced {{ }} in %s" % name
    opened = 0
    for action in actions(text):
        if action.startswith("/*"):
            continue
        word = action.split()[0] if action.split() else ""
        if word in ("if", "range", "with", "define", "block"):
            opened += 1
        elif word == "end":
            opened -= 1
            assert opened >= 0, "%s: {{ end }} without an opening action" % name
    assert opened == 0, "%s: %d action(s) are never closed" % (name, opened)


def test_every_value_a_template_reads_exists_in_values_yaml():
    known = value_paths(VALUES)
    used = set(tuple(path.split(".")) for path in
               re.findall(r"\.Values\.([A-Za-z0-9_.]+)", ALL_TEMPLATES))
    missing = sorted(".".join(path) for path in used - known)
    assert missing == [], "templates read values that values.yaml does not define: %s" % missing


def test_every_top_level_value_is_read_by_a_template():
    used = set(re.findall(r"\.Values\.([A-Za-z0-9_]+)", ALL_TEMPLATES))
    assert set(VALUES) - used == set(), sorted(set(VALUES) - used)


def test_every_leaf_value_is_read_by_a_template():
    leaves = [path for path in value_paths(VALUES)
              if not isinstance(_get(VALUES, path), dict) or _get(VALUES, path) == {}]
    for path in leaves:
        dotted = ".".join(path)
        # A map passed whole through toYaml covers its leaves.
        covered = any(re.search(r"\.Values\.%s\b" % re.escape(".".join(path[:depth])), ALL_TEMPLATES)
                      for depth in range(1, len(path) + 1))
        assert covered, "values.yaml defines %s but no template reads it" % dotted


def _get(node, path):
    for key in path:
        node = node[key]
    return node


def test_every_included_template_is_defined():
    defined = set(re.findall(r'\{\{-?\s*define\s+"([^"]+)"', ALL_TEMPLATES))
    included = set(re.findall(r'include\s+"([^"]+)"', ALL_TEMPLATES))
    assert included - defined == set(), sorted(included - defined)
    assert defined - included == set(), "defined but never used: %s" % sorted(defined - included)


def test_values_are_commented():
    text = lib.read(os.path.join(CHART, "values.yaml"))
    for key in VALUES:
        match = re.search(r"(?m)^%s:" % re.escape(key), text)
        before = text[:match.start()].rstrip("\n").split("\n")[-1]
        documented = before.startswith("#") or key in ("podAnnotations", "nodeSelector",
                                                         "tolerations", "affinity", "quickwit",
                                                         "serviceAccount", "service")
        assert documented, "values.yaml: %s has no comment above it" % key
    assert text.count("# --") >= 20


def test_required_values_have_no_default_and_are_enforced():
    for path, needle in ((("image", "repository"), ".Values.image.repository"),
                         (("objectStoreUrl",), ".Values.objectStoreUrl"),
                         (("quickwit", "indexRootUri"), ".Values.quickwit.indexRootUri"),
                         (("existingSecret",), ".Values.existingSecret")):
        assert _get(VALUES, path) == "", "%s must have no default" % ".".join(path)
        assert re.search(r'required\s+"[^"]+"\s+%s\b' % re.escape(needle), ALL_TEMPLATES), \
            "%s must be enforced with `required`" % needle


def test_chart_matches_the_specs_and_the_image():
    config = TEMPLATE_TEXT["configmap.yaml"]
    deployment = TEMPLATE_TEXT["deployment.yaml"]
    api_port = lib.spec_default_port("LISTEN")
    engine_port = lib.spec_default_port("ENGINE_URL")
    assert "TRAILGREP_LISTEN: 0.0.0.0:%d" % api_port in config
    assert "TRAILGREP_ENGINE_URL: http://127.0.0.1:%d" % engine_port in config
    assert "QW_LISTEN_ADDRESS: 127.0.0.1" in config, "the engine must stay on the loopback address"
    assert "containerPort: %d" % api_port in deployment
    assert VALUES["service"]["port"] == api_port
    assert "path: /healthz" in deployment and "/healthz" in lib.api_paths()
    assert 'args: ["serve"]' in deployment and "serve" in lib.cli_commands()
    assert lib.used_variables(ALL_TEMPLATES) <= lib.spec_variables()
    assert lib.used_variables(lib.read(os.path.join(CHART, "values.yaml"))) <= lib.spec_variables()
    assert VALUES["quickwit"]["image"] == {"repository": "quickwit/quickwit", "tag": "0.9.3",
                                           "pullPolicy": "IfNotPresent"}
    dockerfile = lib.read(os.path.join(lib.DEPLOY, "docker", "Dockerfile"))
    uid = VALUES["securityContext"]["runAsUser"]
    assert "USER %d:%d" % (uid, VALUES["securityContext"]["runAsGroup"]) in dockerfile
    assert VALUES["podSecurityContext"]["fsGroup"] == uid
    assert VALUES["securityContext"]["runAsNonRoot"] is True
    assert VALUES["securityContext"]["allowPrivilegeEscalation"] is False


def test_readiness_asks_whether_the_server_can_serve_and_liveness_whether_it_answers():
    """A pod whose database or engine is gone answers /healthz all the same. Asked for
    readiness too, it kept the pod in the Service."""
    deployment = TEMPLATE_TEXT["deployment.yaml"]
    probes = dict(re.findall(
        r"(?m)^ {10}(startupProbe|livenessProbe|readinessProbe):\n {12}httpGet:\n {14}path: (\S+)",
        deployment))
    assert probes == {"startupProbe": "/healthz", "livenessProbe": "/healthz",
                      "readinessProbe": "/readyz"}
    assert probes["readinessProbe"] != probes["livenessProbe"]
    from trailgrep.api.routes import core
    from trailgrep.server.static import is_api_path
    assert callable(core.readyz) and is_api_path("/readyz")
    assert "`GET /readyz`" in lib.read(os.path.join(lib.SPEC, "api.md"))
    # The answer comes inside the probe's own timeout, with both parts at their bound.
    timeout = int(re.search(r"readinessProbe:\n(?: {12,}.*\n)*? {12}timeoutSeconds: (\d+)",
                            deployment).group(1))
    assert core.READY_DATABASE_SECONDS + core.READY_ENGINE_SECONDS < timeout


def test_one_pod_and_no_engine_port_on_the_service():
    deployment = TEMPLATE_TEXT["deployment.yaml"]
    assert re.search(r"(?m)^  replicas: 1$", deployment)
    assert re.search(r"(?m)^    type: Recreate$", deployment)
    assert ".Values.replica" not in ALL_TEMPLATES, "the replica count must not be configurable"
    service = TEMPLATE_TEXT["service.yaml"]
    assert service.count("- name:") == 1 and "7280" not in service
    assert "containerPort: 7280" not in deployment


# -------------------------------------------------------------------- systemd

def parse_unit(text):
    """A systemd unit as {section: [(key, value), ...]}; keys may repeat."""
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
        assert "=" in stripped, "line %d is not KEY=value: %r" % (number, line)
        key, value = stripped.split("=", 1)
        assert re.match(r"^[A-Za-z]+$", key), "line %d: bad key %r" % (number, key)
        current.append((key, value))
    return sections


def values(section, key):
    return [value for name, value in section if name == key]


@pytest.mark.parametrize("name", UNITS)
def test_units_parse_and_are_hardened(name):
    unit = parse_unit(lib.read(os.path.join(SYSTEMD, name)))
    assert set(unit) == {"Unit", "Service", "Install"}
    service = unit["Service"]
    assert values(service, "User") == ["trailgrep"] and values(service, "Group") == ["trailgrep"]
    assert values(unit["Install"], "WantedBy") == ["multi-user.target"]
    assert values(unit["Unit"], "Description")
    start = values(service, "ExecStart")
    assert len(start) == 1 and start[0].startswith("/"), "ExecStart needs an absolute path"
    assert values(service, "Restart") == ["on-failure"]
    for key, expected in (("NoNewPrivileges", "true"), ("ProtectSystem", "strict"),
                          ("ProtectHome", "true"), ("PrivateTmp", "true")):
        assert values(service, key) == [expected], "%s: %s must be %s" % (name, key, expected)
    assert values(service, "ReadWritePaths") == ["/var/lib/trailgrep"]
    files = values(service, "EnvironmentFile")
    assert len(files) == 1 and files[0].startswith("/etc/trailgrep/")
    example = os.path.basename(files[0]) + ".example"
    assert os.path.exists(os.path.join(SYSTEMD, example)), "%s is missing" % example
    text = lib.read(os.path.join(SYSTEMD, name))
    assert "sudo" not in text and "docker" not in text.lower()
    assert lib.used_variables(text) <= lib.known_variables()


def test_units_run_the_documented_commands_in_order():
    trailgrep = parse_unit(lib.read(os.path.join(SYSTEMD, "trailgrep.service")))
    quickwit = parse_unit(lib.read(os.path.join(SYSTEMD, "trailgrep-quickwit.service")))
    assert values(trailgrep["Service"], "ExecStart") == ["/opt/trailgrep/venv/bin/trailgrep serve"]
    assert "serve" in lib.cli_commands()
    assert values(quickwit["Service"], "ExecStart") == ["/opt/trailgrep/quickwit/quickwit run"]
    assert "trailgrep-quickwit.service" in values(trailgrep["Unit"], "After")[0]
    assert values(trailgrep["Unit"], "Requires") == ["trailgrep-quickwit.service"]
    environment = dict(item.split("=", 1) for item in values(trailgrep["Service"], "Environment"))
    assert environment["TRAILGREP_ENGINE_URL"] == \
        "http://127.0.0.1:%d" % lib.spec_default_port("ENGINE_URL")
    assert environment["TRAILGREP_DATA_DIR"] == "/var/lib/trailgrep"


@pytest.mark.parametrize("name", ["trailgrep.env.example", "quickwit.env.example"])
def test_env_examples_are_plain_and_hold_no_secrets(name):
    text = lib.read(os.path.join(SYSTEMD, name))
    settings = {}
    for line in text.split("\n"):
        if not line or line.startswith("#"):
            continue
        assert re.match(r"^[A-Z][A-Z0-9_]*=\S*$", line), "not NAME=value: %r" % line
        key, value = line.split("=", 1)
        settings[key] = value
    assert lib.used_variables(text) <= lib.known_variables()
    if name == "trailgrep.env.example":
        assert settings["TRAILGREP_SECRET_KEY"] == "" and settings["TRAILGREP_ADMIN_API_KEY"] == ""
        assert settings["TRAILGREP_LISTEN"] == "127.0.0.1:%d" % lib.spec_default_port("LISTEN")
        assert settings["TRAILGREP_OBJSTORE_URL"].startswith("file:///var/lib/trailgrep/")
    else:
        assert settings["QW_LISTEN_ADDRESS"] == "127.0.0.1"


def test_host_quickwit_config_uses_documented_keys_and_the_unit_environment():
    text = lib.read(os.path.join(SYSTEMD, "quickwit.yaml"))
    config = yaml.safe_load(text)
    assert set(config) <= {"version", "cluster_id", "listen_address", "data_dir",
                           "metastore_uri", "default_index_root_uri", "indexer"}
    assert str(config["version"]) in ("0.7", "0.8")
    unit = lib.read(os.path.join(SYSTEMD, "trailgrep-quickwit.service"))
    example = lib.read(os.path.join(SYSTEMD, "quickwit.env.example"))
    for name in re.findall(r"(?m)^[a-z_]+: \$\{([A-Z][A-Z0-9_]*)", text):
        assert name + "=" in unit or re.search(r"(?m)^#? ?%s=" % name, example), \
            "quickwit.yaml reads %s, which neither the unit nor the env file sets" % name
    assert "127.0.0.1" in config["listen_address"]
