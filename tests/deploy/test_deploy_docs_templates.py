"""The pages and READMEs must agree with the files they describe.

Every CloudFormation parameter, Terraform variable, Helm value, Compose setting and
installer option that a page or README names has to exist, with a value the template
accepts. The sizing tables are recomputed from the formulas the page states.
"""

import os
import re

import pytest
import yaml

import deploy_doclib as doc
import deploy_testlib as lib

PAGES = dict((os.path.basename(p.path), p) for p in doc.pages())
READMES = dict((lib.rel(path), doc.Page(path)) for path in doc.readmes())
EVERYTHING = list(PAGES.values()) + list(READMES.values())
CFN_DIR = os.path.join(lib.DEPLOY, "cloudformation")
TF_AWS = os.path.join(lib.DEPLOY, "terraform", "aws")
TF_LOG = os.path.join(lib.DEPLOY, "terraform", "aws-log-source")


# -------------------------------------------------------------- CloudFormation

def templates():
    return dict((name, lib.cfn_load(lib.read(os.path.join(CFN_DIR, name))))
                for name in ("trailgrep-stack.yaml", "trailgrep-log-access.yaml"))


def deploy_commands():
    found = []
    for target in EVERYTHING:
        commands, _ = doc.shell_of(target)
        for command in commands:
            if "aws cloudformation deploy" in command:
                found.append((target.name, command))
    return found


DEPLOYS = deploy_commands()


def test_cloudformation_commands_are_shown():
    assert len(DEPLOYS) >= 6
    assert any("trailgrep-log-access.yaml" in command for _, command in DEPLOYS)


@pytest.mark.parametrize("name, command", DEPLOYS, ids=["%s #%d" % (n, i) for i, (n, _) in enumerate(DEPLOYS)])
def test_cloudformation_deploy_uses_real_parameters_with_valid_values(name, command):
    path = re.search(r"--template-file (\S+)", command).group(1)
    assert os.path.isfile(os.path.join(lib.ROOT, path)), path
    template = templates()[os.path.basename(path)]
    parameters = template["Parameters"]
    assert "--capabilities CAPABILITY_NAMED_IAM" in command, "the templates create named IAM roles"
    assert "--stack-name " in command
    overrides = command.split("--parameter-overrides", 1)[1]
    given = dict(re.findall(r"([A-Za-z]+)=(\"[^\"]*\"|\S+)", overrides))
    assert given, command
    for key, value in given.items():
        assert key in parameters, "%s: %s is not a parameter of %s" % (name, key, path)
        value = value.strip('"')
        if "$" in value:
            continue
        spec = parameters[key]
        if "AllowedValues" in spec:
            assert value in [str(item) for item in spec["AllowedValues"]], (key, value)
        if "AllowedPattern" in spec:
            assert re.fullmatch(spec["AllowedPattern"], value), "%s=%s does not match %s" % (
                key, value, spec["AllowedPattern"])
    if os.path.basename(path) == "trailgrep-log-access.yaml":
        required = set(key for key, spec in parameters.items() if "Default" not in spec)
        assert required <= set(given), sorted(required - set(given))
    if given.get("Compute") == "ecs":
        rule = template["Rules"]["EcsNeedsNetworkImageAndSecrets"]["Assertions"]
        needed = set(re.match(r"(\w+) is required", item["AssertDescription"]).group(1) for item in rule)
        assert needed <= set(given), sorted(needed - set(given))


def test_cloudformation_page_names_real_parameters_and_outputs():
    target = PAGES["aws-cloudformation.md"]
    both = templates()
    parameters = set(both["trailgrep-stack.yaml"]["Parameters"]) | set(both["trailgrep-log-access.yaml"]["Parameters"])
    outputs = set(both["trailgrep-stack.yaml"]["Outputs"]) | set(both["trailgrep-log-access.yaml"]["Outputs"])
    spans = set(doc.code_spans(target.prose_text()))
    camel = set(span for span in spans if re.match(r"^[A-Z][a-z]+(?:[A-Z][A-Za-z]*)+$", span))
    unknown = camel - parameters - outputs - {"CloudShell", "StackSet"}
    assert not unknown, "not in the templates: %s" % sorted(unknown)
    assert set(both["trailgrep-stack.yaml"]["Outputs"]) <= spans, "every output of the main stack is explained"
    for row in doc.table_rows(target.prose_text()):
        if len(row) == 3 and row[0].startswith("`") and row[1].startswith("`"):
            names = re.findall(r"`([A-Za-z]+)`", row[0])
            defaults = re.findall(r"`([^`]+)`", row[1])
            for parameter, default in zip(names, defaults):
                actual = both["trailgrep-stack.yaml"]["Parameters"][parameter].get("Default")
                assert str(actual) == default, "%s default is %s, page says %s" % (parameter, actual, default)


def test_cloudformation_readme_lists_every_parameter():
    text = READMES["deploy/cloudformation/README.md"].prose_text()
    spans = set(doc.code_spans(text))
    for name, template in templates().items():
        missing = set(template["Parameters"]) - spans
        assert not missing, "%s parameters missing from the README: %s" % (name, sorted(missing))
        assert set(template["Outputs"]) <= spans, name


# ------------------------------------------------------------------ Terraform

def module_spec(folder):
    variables, outputs = {}, set()
    for path in lib.walk(folder, (".tf",)):
        if os.sep + "examples" + os.sep in path:
            continue
        for block in lib.hcl_blocks(lib.read(path)):
            if block.kind == "variable":
                variables[block.labels[0]] = block
            elif block.kind == "output":
                outputs.add(block.labels[0])
    return variables, outputs


AWS_VARS, AWS_OUTPUTS = module_spec(TF_AWS)
LOG_VARS, LOG_OUTPUTS = module_spec(TF_LOG)
META = {"source", "version", "providers", "count", "for_each", "depends_on"}


def terraform_snippets():
    found = []
    for target in EVERYTHING:
        for block in target.blocks:
            if block.lang in ("text", "hcl") and re.search(r'(?m)^module "', block.text):
                found.append((target.name, block))
    return found


SNIPPETS = terraform_snippets()


def literals(expr):
    plain = lib.hcl_string(expr)
    if plain is not None:
        return [plain]
    return lib.hcl_string_list(expr) or []


@pytest.mark.parametrize("name, block", SNIPPETS, ids=["%s:%d" % (n, b.line) for n, b in SNIPPETS])
def test_terraform_snippet_uses_declared_variables_with_valid_values(name, block):
    lib.hcl_check_balanced(block.text)
    modules = [b for b in lib.hcl_blocks(block.text) if b.kind == "module"]
    assert modules
    for module in modules:
        attrs = module.attrs()
        source = lib.hcl_string(attrs["source"])
        variables = LOG_VARS if source.endswith("aws-log-source") else AWS_VARS
        assert source.endswith(("terraform/aws", "terraform/aws-log-source")), source
        given = set(attrs) - META
        assert given <= set(variables), "%s: not variables of the module: %s" % (
            name, sorted(given - set(variables)))
        required = set(key for key, spec in variables.items() if "default" not in spec.attrs())
        assert required <= given, "%s: required variables missing: %s" % (name, sorted(required - given))
        compute = lib.hcl_string(attrs.get("compute", '"none"'))
        if compute in ("ecs", "ec2"):
            assert {"vpc_id", "subnet_ids", "trailgrep_image", "secret_key_secret_arn",
                    "admin_api_key_secret_arn", "allowed_cidr_blocks"} <= given, name
        for key in given:
            pattern = re.search(r'regex\("((?:[^"\\]|\\.)*)"', variables[key].body)
            if not pattern:
                continue
            expression = pattern.group(1).replace("\\\\", "\\")
            for value in literals(attrs[key]):
                assert re.search(expression, value), "%s: %s = %s does not match %s" % (
                    name, key, value, expression)
    for module_name, output in re.findall(r"module\.([a-z_]+)\.([a-z_]+)", block.text):
        outputs = LOG_OUTPUTS if module_name == "log_access" else AWS_OUTPUTS
        assert output in outputs, "%s: module.%s.%s is not an output" % (name, module_name, output)


def test_terraform_snippets_cover_every_compute_option():
    text = "\n".join(block.text for name, block in SNIPPETS if name.endswith("aws-terraform.md"))
    for option in ("none", "ecs", "ec2"):
        assert re.search(r'(?m)^\s+compute\s+= "%s"$' % option, text), option
    assert "eks_oidc_provider_arn" in text and "eks_service_account" in text
    assert "aws-log-source" in text


def test_terraform_page_names_real_variables_and_outputs():
    target = PAGES["aws-terraform.md"]
    spans = set(doc.code_spans(target.prose_text()))
    snake = set(span for span in spans if re.match(r"^[a-z]+(?:_[a-z0-9]+)+$", span))
    known = set(AWS_VARS) | set(LOG_VARS) | AWS_OUTPUTS | LOG_OUTPUTS
    assert not snake - known, "not in the modules: %s" % sorted(snake - known)
    assert AWS_OUTPUTS <= spans, "outputs not explained: %s" % sorted(AWS_OUTPUTS - spans)
    count = re.search(r"all (\d+) variables", target.text)
    assert count and int(count.group(1)) == len(AWS_VARS)
    fragments = [b.text for b in target.of("text") if not re.search(r'(?m)^(?:module|terraform) ', b.text)]
    assert fragments, "the page shows at least one single-argument fragment"
    for fragment in re.findall(r"(?m)^  ([a-z_]+) += ", "\n".join(fragments)):
        assert fragment in known | META, fragment


@pytest.mark.parametrize("readme, variables, outputs", [
    ("deploy/terraform/aws/README.md", AWS_VARS, AWS_OUTPUTS),
    ("deploy/terraform/aws-log-source/README.md", LOG_VARS, LOG_OUTPUTS),
])
def test_terraform_readme_lists_every_variable_and_output(readme, variables, outputs):
    spans = set(doc.code_spans(READMES[readme].prose_text()))
    assert set(variables) <= spans, "variables missing: %s" % sorted(set(variables) - spans)
    assert outputs <= spans, "outputs missing: %s" % sorted(outputs - spans)
    for row in doc.table_rows(READMES[readme].prose_text()):
        name = re.match(r"^`([a-z_0-9]+)`$", row[0])
        if name and name.group(1) in variables and len(row) == 3:
            default = variables[name.group(1)].attrs().get("default")
            shown = row[1].strip("`")
            if default is None:
                assert shown == "required", (name.group(1), shown)
            elif re.match(r'^(?:"[^"]*"|\d+|true|false|null|\[\]|\{\})$', default.strip()):
                assert shown in (default.strip(), default.strip().strip('"')) or shown in (
                    "generated", "AL2023 arm64"), "%s: default %s, README %s" % (name.group(1), default, shown)


# ----------------------------------------------------------------------- Helm

def test_helm_commands_set_real_values():
    values = yaml.safe_load(lib.read(os.path.join(lib.DEPLOY, "helm", "trailgrep", "values.yaml")))
    commands = []
    for target in EVERYTHING:
        commands.extend(c for c in doc.shell_of(target)[0] if re.match(r"helm (install|upgrade) ", c))
    assert len(commands) >= 3
    for command in commands:
        assert "deploy/helm/trailgrep" in command
        keys = re.findall(r"--set ([A-Za-z.]+)=", command)
        for key in keys:
            node = values
            for part in key.split("."):
                assert isinstance(node, dict) and part in node, "%s is not in values.yaml" % key
                node = node[part]
        if command.startswith("helm install"):
            assert {"image.repository", "existingSecret", "objectStoreUrl",
                    "quickwit.indexRootUri"} <= set(keys), command


# ------------------------------------------------------------ Docker and local

def test_docker_page_matches_the_compose_file():
    compose = yaml.safe_load(lib.read(os.path.join(lib.DEPLOY, "docker", "docker-compose.yml")))
    env = lib.read(os.path.join(lib.DEPLOY, "docker", "env.example"))
    text = PAGES["docker.md"].text
    for service, spec in compose["services"].items():
        assert "`%s`" % service in text, service
        for port in spec.get("ports", []):
            published = re.sub(r"\$\{BIND_ADDRESS:-([0-9.]+)\}", r"\1", port).rsplit(":", 1)[0]
            assert published in text, "%s publishes %s" % (service, published)
    for volume in compose["volumes"]:
        assert "`%s`" % volume in text, volume
        assert "%s_%s" % (compose["name"], volume) in PAGES["upgrade-and-backup.md"].text or volume == "minio-data"
    for name in re.findall(r"`([A-Z][A-Z0-9_]{3,})`", PAGES["docker.md"].prose_text()):
        assert re.search(r"(?m)^#? ?%s=" % name, env) or name in lib.read(
            os.path.join(lib.DEPLOY, "docker", "docker-compose.yml")), "%s is not a Compose setting" % name
    for line in "\n".join(b.text for b in PAGES["docker.md"].of("text")).split("\n"):
        if "=" in line:
            assert re.search(r"(?m)^#? ?%s=" % line.split("=", 1)[0], env), line
    assert compose["services"]["quickwit"]["image"] in text
    default_image = re.search(r"MINIO_IMAGE:-([^}]+)\}", compose["services"]["minio"]["image"]).group(1)
    assert default_image in text
    base = re.search(r"ARG PYTHON_VERSION=(\S+)", lib.read(os.path.join(lib.DEPLOY, "docker", "Dockerfile")))
    assert "python:%s-slim-bookworm" % base.group(1) in PAGES["upgrade-and-backup.md"].text
    assert "10001" in text and "USER 10001:10001" in lib.read(os.path.join(lib.DEPLOY, "docker", "Dockerfile"))


def test_local_page_matches_the_installer():
    script = lib.read(os.path.join(lib.DEPLOY, "local", "install.sh"))
    text = PAGES["local-quick-start.md"].text
    options = set(re.findall(r"(?m)^\s+(--[a-z-]+)[ )]", script.split("usage()", 1)[1].split("EOF", 2)[1]))
    shown = set(re.findall(r"\| `(--[a-z-]+)", text))
    assert shown == options - {"--help"}, (sorted(shown), sorted(options))
    for message in re.findall(r"\| `(error: [^`]+)`", text):
        # The page shortens the archive name; compare the fixed words of the message.
        message = message.replace("error: ", "").split(" for quickwit-", 1)[0]
        for part in message.split(" or "):
            assert part.strip().rstrip(".") in script, "installer never prints: %s" % part
    assert '"${HOME}/.local/share/trailgrep"' in script and "~/.local/share/trailgrep/bin/trailgrep-engine" in text
    assert 'launcher="${install_dir}/bin/trailgrep-engine"' in script
    version = re.search(r'QUICKWIT_VERSION="([0-9.]+)"', script).group(1)
    assert "quickwit-v%s" % version in text and "Quickwit %s" % version in text
    assert "quickwit-%s.sha256" % version in text
    assert os.path.isfile(os.path.join(lib.DEPLOY, "local", "quickwit-%s.sha256" % version))
    for name, target in PAGES.items():
        assert "sudo" not in target.text, "%s tells the reader to use sudo" % name


# --------------------------------------------------------------------- sizing

SIZES = (2, 4, 8, 16)


def numbers(cell):
    return [float(value.replace(",", "")) for value in re.findall(r"\d[\d,]*(?:\.\d+)?", cell)]


def test_sizing_table_follows_the_stated_formulas():
    rows = [row for row in doc.table_rows(PAGES["sizing.md"].prose_text())
            if len(row) == 5 and re.match(r"^[\d,]+ GB$", row[0])]
    assert [numbers(row[0])[0] for row in rows] == [10, 50, 100, 250, 500, 1000]
    template = templates()["trailgrep-stack.yaml"]["Parameters"]
    for row in rows:
        per_day = numbers(row[0])[0]
        average = per_day * 1024 / 86400
        peak = 2 * average
        cores = peak / 7.5
        vcpu = [size for size in SIZES if size >= 4 * cores][0]
        assert numbers(row[1])[0] == round(average, 2), row
        assert numbers(row[2])[0] == round(peak, 2), row
        assert numbers(row[3])[0] == round(cores, 2), row
        assert numbers(row[4]) == [vcpu, 4 * vcpu], row
        assert str(vcpu * 1024) in template["TaskCpu"]["AllowedValues"], row
        assert str(4 * vcpu * 1024) in template["TaskMemory"]["AllowedValues"], row
    assert template["TaskCpu"]["Default"] == "4096" and template["TaskMemory"]["Default"] == "16384"
    assert AWS_VARS["ecs_cpu"].attrs()["default"] == "4096"
    assert AWS_VARS["ecs_memory"].attrs()["default"] == "16384"
    assert "default to 4 vCPU and 16 GB, the 250 GB row" in PAGES["sizing.md"].text.replace("\n", " ")


def test_storage_table_is_arithmetically_right():
    rows = [row for row in doc.table_rows(PAGES["sizing.md"].prose_text())
            if len(row) == 6 and re.match(r"^[\d,]+ GB$", row[0])]
    assert len(rows) >= 6
    for row in rows:
        raw = numbers(row[0])[0] * numbers(row[1])[0]
        assert numbers(row[2])[0] == raw, row
        assert [numbers(cell)[0] for cell in row[3:]] == [int(raw * 0.25), int(raw * 0.5), raw], row


def test_targets_are_labelled_as_targets_and_match_the_plan():
    text = PAGES["sizing.md"].text
    plan = lib.read(os.path.join(lib.ROOT, "docs", "PLAN.md"))
    for on_page, in_plan in [("150 GB per hour", "150 GB an hour"), ("Under $3 per TB", "under $3 per TB"),
                             ("Under 25%", "under 25%"), ("Under 15 seconds", "p95 under 15 s"),
                             ("Under 300 ms for lookups", "under 300 ms for lookups"),
                             ("under 1.5 s for aggregations", "under 1.5 s for aggregations"),
                             ("Under 10 seconds", "p95 under 10 s")]:
        assert on_page in text, on_page
        assert in_plan in plan, in_plan
    target_rows = [row for row in doc.table_rows(text) if len(row) == 3 and row[2].startswith("Target")]
    assert len(target_rows) == 6, "every row of the targets table says Target"
    assert "**targets**" in text and "not a measurement" in text.replace("\n", " ")
    assert not re.search(r"(?i)\bwe measured\b|\bbenchmarks show\b|\bproven\b", text)
